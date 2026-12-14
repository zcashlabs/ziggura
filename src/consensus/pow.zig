//! Zcash Equihash(200, 9) verification and canonical compact target / work math.
//!
//! Standalone, non-recursive, zero-heap implementation following the Zcash Protocol
//! Specification (sections 5.4.1.10, 7.6, and 7.7).

const std = @import("std");
const assert = std.debug.assert;

pub const header_prefix_bytes: u32 = 140;
pub const solution_bytes: u32 = 1344;
pub const equihash_n: u32 = 200;
pub const equihash_k: u32 = 9;

pub const Error = error{
    ZeroTarget,
    NegativeTarget,
    TargetOverflow,
    TargetExceedsLimit,
    HashExceedsTarget,
    DuplicateIndices,
    OutOfOrderIndices,
    InvalidCollision,
    NonZeroRoot,
};

const collision_bits: u16 = @divExact(equihash_n, equihash_k + 1);
const index_bits: u6 = @intCast(collision_bits + 1);
const index_mask: u32 = (@as(u32, 1) << index_bits) - 1;
const leaf_count: u32 = @as(u32, 1) << equihash_k;
const leaf_hash_bytes: u32 = @divExact(equihash_n, 8);
const hashes_per_blake2b: u32 = @divFloor(512, equihash_n);
const blake2b_digest_bits: u16 = @intCast(equihash_n * hashes_per_blake2b);
const blake2b_digest_bytes: u32 = @divExact(blake2b_digest_bits, 8);

const compact_sign_bit: u32 = 0x0080_0000;
const compact_mantissa_mask: u32 = 0x007f_ffff;
const compact_size_max_decode: u8 = 34;
const compact_size_max_encode: u32 = 33;

const EquihashBlake2b = std.crypto.hash.blake2.Blake2b(blake2b_digest_bits);

const equihash_personalization: [16]u8 = .{
    'Z',
    'c',
    'a',
    's',
    'h',
    'P',
    'o',
    'W',
    @as(u8, equihash_n & 0xff),
    @as(u8, (equihash_n >> 8) & 0xff),
    @as(u8, (equihash_n >> 16) & 0xff),
    @as(u8, (equihash_n >> 24) & 0xff),
    @as(u8, equihash_k & 0xff),
    @as(u8, (equihash_k >> 8) & 0xff),
    @as(u8, (equihash_k >> 16) & 0xff),
    @as(u8, (equihash_k >> 24) & 0xff),
};

const TreeNode = struct {
    hash: u200,
    first_index: u32,
    level: u8,
};

comptime {
    assert(header_prefix_bytes == 140);
    assert(solution_bytes == 1344);
    assert(equihash_n == 200);
    assert(equihash_k == 9);
    assert(equihash_n % (equihash_k + 1) == 0);
    assert(collision_bits == 20);
    assert(index_bits == 21);
    assert(leaf_count == 512);
    assert(leaf_count * index_bits == solution_bytes * 8);
    assert(hashes_per_blake2b == 2);
    assert(blake2b_digest_bits == 400);
    assert(blake2b_digest_bytes == 50);
    assert(leaf_hash_bytes == 25);
    assert(EquihashBlake2b.digest_length == blake2b_digest_bytes);
    assert(EquihashBlake2b.block_length == 128);
    assert(std.mem.eql(u8, equihash_personalization[0..8], "ZcashPoW"));
    assert(std.mem.readInt(u32, equihash_personalization[8..12], .little) == equihash_n);
    assert(std.mem.readInt(u32, equihash_personalization[12..16], .little) == equihash_k);
}

/// Verifies a minimal 1344-byte Zcash Equihash(200, 9) solution against the 140-byte
/// header prefix (version through nonce, excluding compactSize solution length).
pub fn verify_equihash(
    prefix: *const [header_prefix_bytes]u8,
    solution: *const [solution_bytes]u8,
) Error!void {
    assert(prefix.len == header_prefix_bytes);
    assert(solution.len == solution_bytes);

    var indices: [leaf_count]u32 = undefined;
    decode_solution_indices(solution, &indices);

    // Reject duplicate or misordered indices before running 512 BLAKE2b evaluations.
    try check_distinct_indices(&indices);
    try check_tree_order(&indices);

    const base_state = init_equihash_blake2b(prefix);
    try verify_hash_tree(&base_state, &indices);
}

/// Decodes a Bitcoin/Zcash compact `nBits` value into a strictly positive 256-bit target.
/// Rejects zero, negative, and 256-bit overflow encodings without applying network policy.
pub fn decode_target(bits: u32) Error!u256 {
    const size: u8 = @intCast(bits >> 24);
    const is_negative: bool = (bits & compact_sign_bit) != 0;
    const mantissa: u32 = bits & compact_mantissa_mask;
    assert(mantissa <= compact_mantissa_mask);

    if (size <= 3) {
        const shift_bits: u5 = @intCast(8 * (3 - size));
        const shifted: u32 = mantissa >> shift_bits;
        if (shifted == 0) return error.ZeroTarget;
        if (is_negative) return error.NegativeTarget;

        const target: u256 = shifted;
        assert(target > 0);
        assert(target <= compact_mantissa_mask);
        return target;
    }

    if (mantissa == 0) return error.ZeroTarget;
    if (is_negative) return error.NegativeTarget;
    if (size > compact_size_max_decode) return error.TargetOverflow;

    const mantissa_max: u32 = switch (size) {
        34 => 0x0000_00ff,
        33 => 0x0000_ffff,
        else => compact_mantissa_mask,
    };
    if (mantissa > mantissa_max) return error.TargetOverflow;

    const shift_bits: u8 = @intCast(8 * (size - 3));
    const target: u256 = @as(u256, mantissa) << shift_bits;
    assert(target > 0);
    assert((target >> shift_bits) == mantissa);
    return target;
}

/// Encodes a 256-bit target into its canonical compact `nBits` form (`ToCompact`).
pub fn encode_target(target: u256) u32 {
    if (target == 0) return 0;

    const leading_zeros: u16 = @clz(target);
    assert(leading_zeros < 256);
    const bit_length: u16 = 256 - leading_zeros;
    var size: u32 = @divFloor(bit_length + 7, 8);
    assert(size >= 1);
    assert(size <= 32);

    var mantissa: u32 = undefined;
    if (size <= 3) {
        const shift_bits: u5 = @intCast(8 * (3 - size));
        mantissa = @as(u32, @intCast(target)) << shift_bits;
    } else {
        const shift_bits: u8 = @intCast(8 * (size - 3));
        mantissa = @intCast(target >> shift_bits);
    }
    assert(mantissa >= 0x0001_0000);
    assert(mantissa <= 0x00ff_ffff);

    // Shift down by one byte when bit 23 is set so the sign bit stays clear.
    if ((mantissa & compact_sign_bit) != 0) {
        mantissa >>= 8;
        size += 1;
    }
    assert((mantissa & ~compact_mantissa_mask) == 0);
    assert(mantissa != 0);
    assert(size >= 1);
    assert(size <= compact_size_max_encode);

    const bits: u32 = (size << 24) | mantissa;
    assert((bits & compact_sign_bit) == 0);
    return bits;
}

/// Computes canonical block proof-of-work `floor(2^256 / (target + 1))`.
/// Returns 0 for the invalid zero target, matching zcashd `GetBlockProof`.
pub fn work(target: u256) u256 {
    if (target == 0) return 0;
    if (target == std.math.maxInt(u256)) return 1;

    // 2^256 / (T + 1) = ((2^256 - 1 - T) / (T + 1)) + 1 = (~T / (T + 1)) + 1.
    const divisor: u256 = target + 1;
    assert(divisor >= 2);
    const numerator: u256 = ~target;
    const quotient: u256 = @divFloor(numerator, divisor);
    const remainder: u256 = @rem(numerator, divisor);
    assert(remainder < divisor);
    assert(quotient * divisor + remainder == numerator);

    const block_work: u256 = quotient + 1;
    assert(block_work >= 1);
    assert(block_work <= (@as(u256, 1) << 255));
    return block_work;
}

/// Checks that compact `bits` decodes to a valid target <= `limit` and that the raw
/// double-SHA256 header digest (interpreted as a little-endian `u256`) is <= target.
pub fn check_hash(hash: [32]u8, bits: u32, limit: u256) Error!void {
    const target: u256 = try decode_target(bits);
    assert(target > 0);

    if (target > limit) {
        return error.TargetExceedsLimit;
    }

    const hash_value: u256 = std.mem.readInt(u256, &hash, .little);
    if (hash_value > target) {
        return error.HashExceedsTarget;
    }

    assert(hash_value <= target);
    assert(hash_value <= limit);
}

fn decode_solution_indices(
    solution: *const [solution_bytes]u8,
    indices_out: *[leaf_count]u32,
) void {
    var bit_buffer: u32 = 0;
    var bits_buffered: u6 = 0;
    var byte_offset: u32 = 0;

    var index_pos: u32 = 0;
    while (index_pos < leaf_count) : (index_pos += 1) {
        // Each 21-bit index requires at most 3 new bytes (0 + 8 + 8 + 8 = 24 >= 21).
        var read_step: u8 = 0;
        while (read_step < 3) : (read_step += 1) {
            if (bits_buffered >= index_bits) break;
            assert(byte_offset < solution_bytes);
            assert(bits_buffered <= 20);
            bit_buffer = (bit_buffer << 8) | solution[byte_offset];
            bits_buffered += 8;
            byte_offset += 1;
        }
        assert(bits_buffered >= index_bits);
        assert(bits_buffered <= 28);

        bits_buffered -= index_bits;
        const shift_bits: u5 = @intCast(bits_buffered);
        const index_value: u32 = bit_buffer >> shift_bits;
        assert(index_value <= index_mask);
        indices_out[index_pos] = index_value;

        const keep_mask: u32 = (@as(u32, 1) << shift_bits) - 1;
        bit_buffer &= keep_mask;
    }

    assert(byte_offset == solution_bytes);
    assert(bits_buffered == 0);
    assert(bit_buffer == 0);
}

fn check_distinct_indices(indices: *const [leaf_count]u32) Error!void {
    var buffer_a: [leaf_count]u32 = indices.*;
    var buffer_b: [leaf_count]u32 = undefined;

    // Non-recursive bottom-up merge sort guarantees O(N log N) worst-case time.
    var run_len: u32 = 1;
    var pass: u8 = 0;
    while (pass < equihash_k) : (pass += 1) {
        if ((pass & 1) == 0) {
            merge_sorted_runs(&buffer_a, &buffer_b, run_len);
        } else {
            merge_sorted_runs(&buffer_b, &buffer_a, run_len);
        }
        run_len *= 2;
    }
    assert(run_len == leaf_count);

    const sorted: *const [leaf_count]u32 = if ((equihash_k & 1) == 1) &buffer_b else &buffer_a;
    assert(sorted[0] <= index_mask);

    var pos: u32 = 1;
    while (pos < leaf_count) : (pos += 1) {
        assert(sorted[pos] <= index_mask);
        assert(sorted[pos - 1] <= sorted[pos]);
        if (sorted[pos - 1] == sorted[pos]) {
            return error.DuplicateIndices;
        }
    }
    assert(sorted[0] < sorted[leaf_count - 1]);
}

fn merge_sorted_runs(
    source: *const [leaf_count]u32,
    target: *[leaf_count]u32,
    run_len: u32,
) void {
    assert(run_len >= 1);
    assert(run_len < leaf_count);
    assert((run_len & (run_len - 1)) == 0);
    assert(leaf_count % (run_len * 2) == 0);

    const pair_len: u32 = run_len * 2;
    var base: u32 = 0;
    while (base < leaf_count) : (base += pair_len) {
        const left_end: u32 = base + run_len;
        const right_end: u32 = left_end + run_len;
        var left: u32 = base;
        var right: u32 = left_end;
        var out: u32 = base;

        while (out < right_end) : (out += 1) {
            if (left == left_end) {
                target[out] = source[right];
                right += 1;
            } else {
                if (right == right_end) {
                    target[out] = source[left];
                    left += 1;
                } else {
                    if (source[left] <= source[right]) {
                        target[out] = source[left];
                        left += 1;
                    } else {
                        target[out] = source[right];
                        right += 1;
                    }
                }
            }
        }
        assert(left == left_end);
        assert(right == right_end);
    }
}

fn check_tree_order(indices: *const [leaf_count]u32) Error!void {
    // At every round r in 1..=k, each subtree's left half must precede its right half
    // lexicographically. Distinctness is already checked, so the first index decides.
    var round: u8 = 1;
    while (round <= equihash_k) : (round += 1) {
        const half_width: u32 = @as(u32, 1) << @intCast(round - 1);
        const full_width: u32 = half_width * 2;
        assert(full_width <= leaf_count);
        assert(leaf_count % full_width == 0);

        var start: u32 = 0;
        while (start < leaf_count) : (start += full_width) {
            const left_first: u32 = indices[start];
            const right_first: u32 = indices[start + half_width];
            assert(left_first <= index_mask);
            assert(right_first <= index_mask);
            assert(left_first != right_first);
            if (left_first > right_first) {
                return error.OutOfOrderIndices;
            }
        }
    }
}

fn init_equihash_blake2b(prefix: *const [header_prefix_bytes]u8) EquihashBlake2b {
    assert(prefix.len == header_prefix_bytes);
    assert(EquihashBlake2b.digest_length == blake2b_digest_bytes);

    var state = EquihashBlake2b.init(.{
        .key = null,
        .salt = null,
        .context = equihash_personalization,
        .expected_out_bits = blake2b_digest_bits,
    });
    // Absorb the 140-byte prefix once so each leaf hashes only its 4-byte index suffix.
    state.update(prefix);
    return state;
}

fn compute_leaf_hash(base_state: *const EquihashBlake2b, index: u32) u200 {
    assert(index <= index_mask);

    const generator_index: u32 = @divFloor(index, hashes_per_blake2b);
    const half_index: u32 = index % hashes_per_blake2b;
    assert(half_index < hashes_per_blake2b);

    var generator_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &generator_bytes, generator_index, .little);

    var state = base_state.*;
    state.update(&generator_bytes);

    var digest: [blake2b_digest_bytes]u8 = undefined;
    state.final(&digest);

    const byte_offset: u32 = half_index * leaf_hash_bytes;
    assert(byte_offset % leaf_hash_bytes == 0);
    assert(byte_offset + leaf_hash_bytes <= blake2b_digest_bytes);

    return std.mem.readInt(u200, digest[byte_offset..][0..leaf_hash_bytes], .big);
}

fn verify_hash_tree(
    base_state: *const EquihashBlake2b,
    indices: *const [leaf_count]u32,
) Error!void {
    // Post-order binary carry stack reduces 512 leaves using at most k + 1 = 10 slots.
    var stack: [equihash_k + 1]TreeNode = undefined;
    var stack_len: u8 = 0;
    var merge_count: u32 = 0;

    var leaf_pos: u32 = 0;
    while (leaf_pos < leaf_count) : (leaf_pos += 1) {
        const leaf_index: u32 = indices[leaf_pos];
        assert(leaf_index <= index_mask);
        assert(stack_len == @popCount(leaf_pos));

        var current = TreeNode{
            .hash = compute_leaf_hash(base_state, leaf_index),
            .first_index = leaf_index,
            .level = 0,
        };

        var merge_step: u8 = 0;
        while (merge_step < equihash_k) : (merge_step += 1) {
            if (stack_len == 0) break;
            const top = stack[stack_len - 1];
            if (top.level != current.level) break;
            stack_len -= 1;
            current = try combine_tree_nodes(top, current);
            merge_count += 1;
        }
        assert(merge_step == @ctz(leaf_pos + 1));
        assert(stack_len <= equihash_k);
        if (stack_len > 0) assert(stack[stack_len - 1].level > current.level);

        stack[stack_len] = current;
        stack_len += 1;
    }

    assert(merge_count == leaf_count - 1);
    assert(stack_len == 1);
    assert(stack[0].level == equihash_k);
    assert(stack[0].hash == 0);
}

fn combine_tree_nodes(left: TreeNode, right: TreeNode) Error!TreeNode {
    assert(left.level == right.level);
    assert(left.level < equihash_k);
    assert(left.first_index < right.first_index);

    const prev_zero_bits: u16 = @as(u16, left.level) * collision_bits;
    assert(@clz(left.hash) >= prev_zero_bits);
    assert(@clz(right.hash) >= prev_zero_bits);

    const next_level: u8 = left.level + 1;
    const combined_hash: u200 = left.hash ^ right.hash;

    if (next_level < equihash_k) {
        const required_zero_bits: u16 = @as(u16, next_level) * collision_bits;
        if (@clz(combined_hash) < required_zero_bits) {
            return error.InvalidCollision;
        }
        assert(@clz(combined_hash) >= required_zero_bits);
    } else {
        assert(next_level == equihash_k);
        if (combined_hash != 0) {
            return error.NonZeroRoot;
        }
        assert(@clz(combined_hash) == equihash_n);
    }

    return .{
        .hash = combined_hash,
        .first_index = left.first_index,
        .level = next_level,
    };
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;
const Sha256 = std.crypto.hash.sha2.Sha256;

const mainnet_pow_limit: u256 = (@as(u256, 1) << 243) - 1;
const testnet_pow_limit: u256 = (@as(u256, 1) << 251) - 1;
const header_total_bytes: u32 = header_prefix_bytes + 3 + solution_bytes;

const mainnet_block_0 = @embedFile("../testdata/mainnet/main-0.bin");
const mainnet_block_1 = @embedFile("../testdata/mainnet/main-1.bin");
const mainnet_block_2 = @embedFile("../testdata/mainnet/main-2.bin");
const mainnet_block_3 = @embedFile("../testdata/mainnet/main-3.bin");
const mainnet_block_4 = @embedFile("../testdata/mainnet/main-4.bin");
const mainnet_block_5 = @embedFile("../testdata/mainnet/main-5.bin");
const mainnet_block_6 = @embedFile("../testdata/mainnet/main-6.bin");
const mainnet_block_7 = @embedFile("../testdata/mainnet/main-7.bin");
const mainnet_block_8 = @embedFile("../testdata/mainnet/main-8.bin");
const mainnet_block_9 = @embedFile("../testdata/mainnet/main-9.bin");

// Mainnet block 202 header (1487 bytes, adjusted difficulty nBits = 0x1e3936f6).
const mainnet_block_202_header_hex =
    "04000000efaac18270e32193ed370edc5248fc82c2f10631a41bac03c250eca374360000c04ad19e" ++
    "73aa798345431eb39c14094cc1f3a12298a5a942e6a9aba7c2bc6ae0000000000000000000000000" ++
    "0000000000000000000000000000000000000000637e1358f636391e980c00380000000000000000" ++
    "38000c990a000000000000000000000000000003fd4005018016942ceb483b769826e7b73d025677" ++
    "fc97e9cc27e3c42e720f087fe35ab55d8bdde092bbed994b9e03cc1aa721c81529abdaa715ac6d9c" ++
    "aa0ae69f3a814a64ccf1002bae0bd9a937af745a7d471bbc1b368707de40405e84f50de73be22ad0" ++
    "7d1d8636e833e1d5223edeb0699e6f0507f304aecaf4b91f04d4bbd8a32af52c262792edc5cb3016" ++
    "ee267412b2113a94234030cc1abad860c2ef674346c2a861220e5af07742b705b503afd9d5d77f2a" ++
    "9443d70772814e1424d4ab7d0d4d2ba04db67711f0b8f0de0de179708fdcf541301419ff080bed8b" ++
    "47fbe5f1431bee9c7d5c99f480541c7bcabbdea2a16f19eb9400dfcf6191d62598da800a2634e3fc" ++
    "75411fc9b2e104a442fa34df6e36712d119b21cc1cb0cd5bc0ea614c194f6b554176d9e8190f120e" ++
    "cb53904996acfdd6ce467ac5a710a75fc4b811b60a34f588e644524311cef3b282a97ea373472c05" ++
    "056a8c8264d56f905c065495ce29320b22bd0f6f140d4fee47d98cc4d018136c3faed8f133de56c2" ++
    "72080dc135756f452bb249f640a9f02c1240c019a88409295b9f78ed8c6d94d172dd52b03e2a10be" ++
    "7776aa0add3fd049d27049e91df2c5aa48268a29c8dc06fd0bef5d7ea8c5900a64552243a1cec338" ++
    "d8607d64ea0e6f66d5cac9a719ff8f25fa40ce84367b6f5483bb1cb12dfa62d0453360da72fdaf20" ++
    "1ab93979d7780005384997726e29afcbdfd0d233a46786d98e3edd210c3fdd23b0c57d41c235d545" ++
    "9347514343ffde132f2febf54fc918943d0a53a35ad6f31bd4f6aebe954b832776e75ef80fffca98c" ++
    "90405d5f29a4f71d3c4e00e6c6c722a0f6ba1214793ac03e88b4682a31a6508289e233065a6013b9" ++
    "65e72ba48e5af9936c5ce783919242aece8c6f38cbb8e638a5a372e66021615abb9321e4a02f4cf9" ++
    "e07e4eb65ca8b6d3de9ef42d50eaf01ec9a3b039bcdd3403cb273f5b6f57595073109210df040bbf" ++
    "1cceee39d7f493828df317f0c6e5dc00025b173191c8b0986d437b385294ad013cdc83f8ffb267c0" ++
    "d9fa9e7d4bfb320a547e433654deffdb079700246ec9de9225b3b7a28d26691e2645dc718736a740" ++
    "a64afd48a287a79da4900a917daddfa730437efbd0b0bd3f8c44cfba53da5221e459b604b37b7bc9" ++
    "ea21315e220fad31772ac4754198eb6374dbdfdf9f70301f1bbfe05d0ebb48a1d108df04cd7dd430" ++
    "cb40de913ab0db41095b02ceada44a90e4bab2980102c85961bf4565bb469718370fd6ba461604fa" ++
    "b289cdfd7f258741b32b3699dab5d06b85d7e6478d21efbf38425025c502024116d5729d560b378f" ++
    "e6649e01b38faca16eb07c1b8506418e67dd3bc885efebcf36a2a7df416e9f5346054c493e179f59" ++
    "3bfda2a32d15898b26718f56a931a87c187ac383c78197ad577673cdd86e30348d096225beeabdfc" ++
    "2153f1e6297d9de425428ae0ebe7e7cb3867d6db623a7553e67255a750414d0dc0bdd6232bfb18fb" ++
    "39173a220665a55ea26b91e95741ec3f36f6771072bbb69290df67c8e22e89b1fa0860938bf3bb81" ++
    "9978d24df3296cc98b19f5be85ce66e293885d94a16949bd530ed6181edeb3769fe9bd5ee1b4dc40" ++
    "5a14e3e6294f31279ff7e1556ae199c02552f6fa55f9ba49145ed23f4d8a6f82f01d72a18e986035" ++
    "6a463aad1d493c1ac1329526e042904a5288d4e18cf4b12a55d801f89f1e4eaba7eeae1740e1c806" ++
    "21a60f65db9dd5d3f652de2746d983d59e534daf7cb1a9dadbf1da49c31bb7de24027e0e5d20574b" ++
    "5947710e78e2766ea7483f89bb356aeac08bd4e54d43cc12add3d76d20c19f9fa1ac695b6ef967e4" ++
    "bf878ba41136856f84545573bf750f5e0e371e0dd910a52ddd630115699625664dd8d1c763a21da1" ++
    "9aaaf4c1f6c7b";

// Mainnet Sapling activation block 419,200 header (1487 bytes, nBits = 0x1c03f492).
const mainnet_block_419200_header_hex =
    "04000000955294c5e5836bdacdcd8eb358cd8f795e0c4cd7c0bb08eb193b5c02000000000c82145f" ++
    "1d1d054213770cd521bb07307a725c539bba4d581b42b4999921f642fbc2f4300c01f0b7820d00e3" ++
    "347c8da4ee614674376cbc45359daa54f9b5493e496dd65b92f4031c3100553810eb8e1d00000000" ++
    "000000000000000000000000000000001f3da4d5fd400500c41b8349c3eef02a796443f14a859218" ++
    "677fcd340cc0fbb6d8a8575b458970d804c0d69d654c6d2c93102a6be5fd17fb25b099e500a656af" ++
    "764a8f7daa425aeb74e519200dc3c42ec5f4304de5bf76571d1513055b4963ed996a0fbd8792ce6b" ++
    "b7c7b4ed29f33f2c13d402fa096826ff7395646ee5c76641bf5ed4edf10d84bc81594e6ef16cdcf3" ++
    "9279fc9c7d2a728f6987195cdf705d13f706b6bd665661b97c464ed2b4c7f9022ab1ad479ca1a1c3" ++
    "93a33b84bf242313fc3d15a06d2316242c22d4c18870580a49e505ff2db1b9ff9207a343dc77a50c" ++
    "89eb8f90de2c2ab9f9fecff780ca3d12ed8332f15565ab85750281db1e9b784e3ccdfb0b97ac556b" ++
    "e8c25f5d291a9d21ec1a1acf7a5a8a5b1c02a1f4932553ebe6327438d5b9fcb97e748ddcf728b30a" ++
    "aff0a54b69399083207b44502e3b1e7dbc08451dca7ba89c75ad776f662a86c6f91aee28fbe63d03" ++
    "9e37b20a34e2ddbfe961188ad378f920a9fa41620e09fe7ddacae462b8fe426ef6b4aa4526eabecc" ++
    "c606fd430cfb89c4b494c9b135ec7cf0d0a95875c7a60cd847ba861ebbe36bb7b11eb5745947550d" ++
    "5abfbf087e4bf8d39c2e62fee152dafdb6b28115759a7d4a0ae3d2e5db88059653751490d1f3efdd" ++
    "56f7d3a3ab16e87604588b076d635953c1a9b4940d4639939dae349d4f7337975622fb10d5320d76" ++
    "17a5d983d66ea90826c3adb2442d5722fec28080f5ff1e12289a3ac7383685965f931debf812d67f" ++
    "216b52b9bc061b5adb20e6454a39cc49f26d75441cb6779c196747ccd3b04c07542c55d6890b7b30" ++
    "f6e8e95df7be654afc182f12db657fa704f615d9bcc238072f5af12c445633b53a4baf4d40e958d9" ++
    "6f44c5bc54c00c82b2427630f4266885e58257280be032f56da837ac017ed03c10112d1689c4b39f" ++
    "4bd34253b5ee1ef8f7fb60235c9086026ad116a2125c47942778f5067f64bb141639689a0fa787ce" ++
    "c386efebaebc6101db9d50fe2c5f1223370af3b316b1d6d391318860d8158d3ad58a72de2d3c486c" ++
    "7c99a15cf075107dc8f0c6669b926ae874fd5b0a4fd187da2222fbde65c7d0c84962a9fee576dbde" ++
    "0ee0ff175869a8cb7e30412316cb11c865d13a8966134676896b66ed0b725bb4254160360e547499" ++
    "175e1ab206b7614a84b86d367424d05fab3563e61581c806b0a62609322a3bba55457a20391cb245" ++
    "479e300a3a1cb4d4de35382df2c223c3d3f7549525ccdb23fa099638768dd8a459cbcf818c23e797" ++
    "e11f0777b6ee24d1ab5c6b4fa2d0a78932512b252b59d07a5f005c0d5b0c6d09ed4af7de1770dac2" ++
    "cea9fc47d798db2a210a3c658b93d2bca4dda5787cb27ebe507ad2f5360e88df04438cddc5c4fd82" ++
    "b0ebf105629b9b9aa3571bb134b6198eada18bb6e57329b4fd075d355ebfc50285ebddec1c91296a" ++
    "e824bfb5f21351605b399f6610665362f14f030b242e42b3bbe095d4c05dda00a4081e5ee2290993" ++
    "87953651b5789b1702bb52763f9f3e80fe436adb43e912fd25d7bdec506ef9cb99a61f139bb30929" ++
    "8fa67d1f2349cecd4f1996d8ead878ed33804b6f2c4e9635aa44575b1dbf6796dabb7c81db29ae7d" ++
    "4f16fb6991dc1123c1534848a796a93cf5fa2b24beed0c93cdc3547b044d44d3fcd251adb3cf4302" ++
    "cad7ae5260dc895955a79a8df87bd63b491d6b681f4ab742e6917a2b803794d46ad66811ee75d1d3" ++
    "680f47496828ead44bc66ac11d6550aa45c461381e1010171a54ad97dd0b32f3939b021ff86d78e6" ++
    "5b2e4f04dcae264014c271707a90e2a7efbf71c50d9531fd1720344b252c37716ac72300b53c73a1" ++
    "9275b0586009b404ddd2925b8557e0220bf83e8c1f58d7bc933c1a76920009d02281ffbb62e3fa51" ++
    "241183de9e61a4";

fn test_double_sha256(bytes: []const u8) [32]u8 {
    assert(bytes.len > 0);
    var first_digest: [32]u8 = undefined;
    var second_digest: [32]u8 = undefined;
    Sha256.hash(bytes, &first_digest, .{});
    Sha256.hash(&first_digest, &second_digest, .{});
    assert(first_digest.len == 32);
    return second_digest;
}

fn test_encode_indices(
    indices: *const [leaf_count]u32,
    solution_out: *[solution_bytes]u8,
) void {
    var bit_buffer: u32 = 0;
    var bits_buffered: u6 = 0;
    var byte_offset: u32 = 0;

    var index_pos: u32 = 0;
    while (index_pos < leaf_count) : (index_pos += 1) {
        const index_value: u32 = indices[index_pos];
        assert(index_value <= index_mask);
        bit_buffer = (bit_buffer << index_bits) | index_value;
        bits_buffered += index_bits;

        var write_step: u8 = 0;
        while (write_step < 3) : (write_step += 1) {
            if (bits_buffered < 8) break;
            bits_buffered -= 8;
            const shift_bits: u5 = @intCast(bits_buffered);
            solution_out[byte_offset] = @truncate(bit_buffer >> shift_bits);
            byte_offset += 1;
            const keep_mask: u32 = (@as(u32, 1) << shift_bits) - 1;
            bit_buffer &= keep_mask;
        }
    }
    assert(byte_offset == solution_bytes);
    assert(bits_buffered == 0);
}

fn test_parse_hex_fixed(comptime byte_count: u32, hex: *const [byte_count * 2]u8) [byte_count]u8 {
    assert(hex.len == byte_count * 2);
    var out: [byte_count]u8 = undefined;
    var byte_pos: u32 = 0;
    while (byte_pos < byte_count) : (byte_pos += 1) {
        const hi: u8 = test_hex_nibble(hex[byte_pos * 2]);
        const lo: u8 = test_hex_nibble(hex[byte_pos * 2 + 1]);
        out[byte_pos] = (hi << 4) | lo;
    }
    assert(byte_pos == byte_count);
    return out;
}

fn test_hex_nibble(ch: u8) u8 {
    assert((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
    if (ch >= '0' and ch <= '9') {
        return ch - '0';
    }
    assert(ch >= 'a' and ch <= 'f');
    return ch - 'a' + 10;
}

fn test_verify_block_header(header: *const [header_total_bytes]u8) Error![32]u8 {
    assert(header[140] == 0xfd);
    assert(header[141] == 0x40);
    assert(header[142] == 0x05);

    const prefix: *const [header_prefix_bytes]u8 = header[0..header_prefix_bytes];
    const solution: *const [solution_bytes]u8 = header[143..header_total_bytes];
    const bits: u32 = std.mem.readInt(u32, header[104..108], .little);
    const hash: [32]u8 = test_double_sha256(header);

    try verify_equihash(prefix, solution);
    try check_hash(hash, bits, mainnet_pow_limit);
    return hash;
}

fn test_swap_subtrees(
    solution: *const [solution_bytes]u8,
    round: u8,
    swapped_out: *[solution_bytes]u8,
) void {
    assert(round >= 1);
    assert(round <= equihash_k);
    var indices: [leaf_count]u32 = undefined;
    decode_solution_indices(solution, &indices);

    const half_width: u32 = @as(u32, 1) << @intCast(round - 1);
    var offset: u32 = 0;
    while (offset < half_width) : (offset += 1) {
        const tmp: u32 = indices[offset];
        indices[offset] = indices[half_width + offset];
        indices[half_width + offset] = tmp;
    }
    test_encode_indices(&indices, swapped_out);
}

fn test_reference_decode_target(bits: u32) Error!u256 {
    const size: u8 = @intCast(bits >> 24);
    const negative: bool = (bits & compact_sign_bit) != 0;
    const raw_mantissa: u32 = bits & compact_mantissa_mask;
    assert(raw_mantissa <= compact_mantissa_mask);

    if (size <= 3) {
        const shift: u5 = @intCast(8 * (3 - size));
        const val: u32 = raw_mantissa >> shift;
        if (val == 0) return error.ZeroTarget;
        if (negative) return error.NegativeTarget;
        return val;
    }
    if (raw_mantissa == 0) return error.ZeroTarget;
    if (negative) return error.NegativeTarget;

    const shift_u16: u16 = @as(u16, size - 3) * 8;
    const wide: u512 = @as(u512, raw_mantissa) << @intCast(@min(shift_u16, 264));
    if (shift_u16 >= 256 or wide > std.math.maxInt(u256)) {
        return error.TargetOverflow;
    }
    assert(wide > 0);
    return @intCast(wide);
}

test "equihash protocol spec bit packing vector" {
    // Zcash Protocol Spec section 7.7.1: 1-based [69, 42, 2^21] -> 0-based [68, 41, 2^21 - 1].
    var indices: [leaf_count]u32 = [_]u32{0} ** leaf_count;
    indices[0] = 68;
    indices[1] = 41;
    indices[2] = index_mask;

    var encoded: [solution_bytes]u8 = undefined;
    test_encode_indices(&indices, &encoded);
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 2, 32, 0, 10, 127, 255 }, encoded[0..7]);

    var decoded: [leaf_count]u32 = undefined;
    decode_solution_indices(&encoded, &decoded);
    try testing.expectEqualSlices(u32, &indices, &decoded);
}

test "equihash blake2b streaming matches one-shot generator" {
    const prefix: *const [header_prefix_bytes]u8 = mainnet_block_0[0..header_prefix_bytes];
    const base_state = init_equihash_blake2b(prefix);
    const sample_indices = [_]u32{ 0, 1, 2, 3, 42, 43, 1048575, index_mask - 1, index_mask };

    var idx_pos: u32 = 0;
    while (idx_pos < sample_indices.len) : (idx_pos += 1) {
        const index: u32 = sample_indices[idx_pos];
        var input: [header_prefix_bytes + 4]u8 = undefined;
        @memcpy(input[0..header_prefix_bytes], prefix);
        std.mem.writeInt(u32, input[header_prefix_bytes..], index >> 1, .little);

        var direct_digest: [blake2b_digest_bytes]u8 = undefined;
        EquihashBlake2b.hash(&input, &direct_digest, .{
            .key = null,
            .salt = null,
            .context = equihash_personalization,
            .expected_out_bits = blake2b_digest_bits,
        });

        const half_offset: u32 = (index & 1) * leaf_hash_bytes;
        const expected: u200 = std.mem.readInt(
            u200,
            direct_digest[half_offset..][0..leaf_hash_bytes],
            .big,
        );
        try testing.expectEqual(expected, compute_leaf_hash(&base_state, index));
    }
}

test "real mainnet genesis through block 9 verify and link" {
    const blocks = [_][]const u8{
        mainnet_block_0,
        mainnet_block_1,
        mainnet_block_2,
        mainnet_block_3,
        mainnet_block_4,
        mainnet_block_5,
        mainnet_block_6,
        mainnet_block_7,
        mainnet_block_8,
        mainnet_block_9,
    };
    const expected_genesis_be = test_parse_hex_fixed(
        32,
        "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08",
    );

    var prev_hash: [32]u8 = [_]u8{0} ** 32;
    var height: u32 = 0;
    while (height < blocks.len) : (height += 1) {
        const block = blocks[height];
        try testing.expect(block.len >= header_total_bytes);
        const header: *const [header_total_bytes]u8 = block[0..header_total_bytes];
        try testing.expectEqualSlices(u8, &prev_hash, header[4..36]);

        const bits: u32 = std.mem.readInt(u32, header[104..108], .little);
        try testing.expectEqual(@as(u32, 0x1f07_ffff), bits);
        const target = try decode_target(bits);
        try testing.expectEqual(bits, encode_target(target));
        try testing.expectEqual(@as(u256, 8192), work(target));

        const block_hash = try test_verify_block_header(header);
        if (height == 0) {
            var hash_be = block_hash;
            std.mem.reverse(u8, &hash_be);
            try testing.expectEqualSlices(u8, &expected_genesis_be, &hash_be);
        }
        prev_hash = block_hash;
    }
}

test "real mainnet blocks 202 and 419200 verify with adjusted targets" {
    const header_202 = test_parse_hex_fixed(header_total_bytes, mainnet_block_202_header_hex);
    const bits_202: u32 = std.mem.readInt(u32, header_202[104..108], .little);
    try testing.expectEqual(@as(u32, 0x1e39_36f6), bits_202);
    const target_202 = try decode_target(bits_202);
    try testing.expectEqual(@as(u256, 0x3936f6) << 216, target_202);
    try testing.expectEqual(bits_202, encode_target(target_202));
    try testing.expectEqual(@as(u256, 293_232), work(target_202));

    var hash_202_be = try test_verify_block_header(&header_202);
    std.mem.reverse(u8, &hash_202_be);
    const expected_202_be = test_parse_hex_fixed(
        32,
        "0000178e7e991f6f4c787cab18325c6a9a2933cffd4d2d65f7e615dc79ecd46d",
    );
    try testing.expectEqualSlices(u8, &expected_202_be, &hash_202_be);

    const header_419200 = test_parse_hex_fixed(
        header_total_bytes,
        mainnet_block_419200_header_hex,
    );
    const bits_419200: u32 = std.mem.readInt(u32, header_419200[104..108], .little);
    try testing.expectEqual(@as(u32, 0x1c03_f492), bits_419200);
    const target_419200 = try decode_target(bits_419200);
    try testing.expectEqual(@as(u256, 0x03f492) << 200, target_419200);
    try testing.expectEqual(bits_419200, encode_target(target_419200));
    try testing.expectEqual(@as(u256, 277_980_672_784), work(target_419200));

    var hash_419200_be = try test_verify_block_header(&header_419200);
    std.mem.reverse(u8, &hash_419200_be);
    const expected_419200_be = test_parse_hex_fixed(
        32,
        "00000000025a57200d898ac7f21e26bf29028bbe96ec46e05b2c17cc9db9e4f3",
    );
    try testing.expectEqualSlices(u8, &expected_419200_be, &hash_419200_be);
}

test "invalid equihash variants derived from genesis are rejected" {
    const valid_prefix: *const [header_prefix_bytes]u8 = mainnet_block_0[0..header_prefix_bytes];
    const valid_solution: *const [solution_bytes]u8 = mainnet_block_0[143..header_total_bytes];

    // Mutating any header field (version, prev, merkle, reserved, time, bits, nonce) fails.
    const prefix_offsets = [_]u32{ 0, 4, 36, 68, 100, 104, 108, 139 };
    var pos: u32 = 0;
    while (pos < prefix_offsets.len) : (pos += 1) {
        var mutated_prefix = valid_prefix.*;
        mutated_prefix[prefix_offsets[pos]] ^= 0x01;
        try testing.expectError(
            Error.InvalidCollision,
            verify_equihash(&mutated_prefix, valid_solution),
        );
    }

    // Swapping left and right halves at every round 1..9 breaks ordering only.
    var round: u8 = 1;
    while (round <= equihash_k) : (round += 1) {
        var swapped: [solution_bytes]u8 = undefined;
        test_swap_subtrees(valid_solution, round, &swapped);
        try testing.expectError(Error.OutOfOrderIndices, verify_equihash(valid_prefix, &swapped));
    }

    // Duplicate index variants (adjacent, distant, and mirrored half) all fail.
    var indices: [leaf_count]u32 = undefined;
    decode_solution_indices(valid_solution, &indices);
    var dup_solution: [solution_bytes]u8 = undefined;

    var adj_dup = indices;
    adj_dup[1] = adj_dup[0];
    test_encode_indices(&adj_dup, &dup_solution);
    try testing.expectError(Error.DuplicateIndices, verify_equihash(valid_prefix, &dup_solution));

    var far_dup = indices;
    far_dup[256] = far_dup[0];
    test_encode_indices(&far_dup, &dup_solution);
    try testing.expectError(Error.DuplicateIndices, verify_equihash(valid_prefix, &dup_solution));

    var mirror_dup = indices;
    @memcpy(mirror_dup[256..512], mirror_dup[0..256]);
    test_encode_indices(&mirror_dup, &dup_solution);
    try testing.expectError(Error.DuplicateIndices, verify_equihash(valid_prefix, &dup_solution));

    // Constant solutions and cross-block mismatch fail closed.
    const zero_sol = [_]u8{0x00} ** solution_bytes;
    const ones_sol = [_]u8{0xff} ** solution_bytes;
    try testing.expectError(Error.DuplicateIndices, verify_equihash(valid_prefix, &zero_sol));
    try testing.expectError(Error.DuplicateIndices, verify_equihash(valid_prefix, &ones_sol));

    const block_1_prefix: *const [header_prefix_bytes]u8 = mainnet_block_1[0..header_prefix_bytes];
    try testing.expectError(
        Error.InvalidCollision,
        verify_equihash(block_1_prefix, valid_solution),
    );
}

test "combine_tree_nodes enforces exact bit boundaries on every round" {
    // Intermediate rounds 1..8 require 20 * next_level leading zeros.
    var level: u8 = 0;
    while (level < equihash_k - 1) : (level += 1) {
        const next_level: u8 = level + 1;
        const required_zeros: u16 = @as(u16, next_level) * collision_bits;
        const failing_bit: u8 = @intCast(equihash_n - required_zeros);
        const passing_bit: u8 = failing_bit - 1;

        const left = TreeNode{ .hash = 0, .first_index = 10, .level = level };
        const bad_right = TreeNode{
            .hash = @as(u200, 1) << failing_bit,
            .first_index = 20,
            .level = level,
        };
        try testing.expectError(Error.InvalidCollision, combine_tree_nodes(left, bad_right));

        const good_right = TreeNode{
            .hash = @as(u200, 1) << passing_bit,
            .first_index = 20,
            .level = level,
        };
        const merged = try combine_tree_nodes(left, good_right);
        try testing.expectEqual(next_level, merged.level);
        try testing.expectEqual(@as(u32, 10), merged.first_index);
    }

    // Final round (level 8 -> 9) requires all 200 bits to cancel to zero.
    const left_final = TreeNode{ .hash = 0x1_2345_6789, .first_index = 1, .level = 8 };
    const bad_lsb = TreeNode{ .hash = 0x1_2345_6788, .first_index = 2, .level = 8 };
    const bad_chunk = TreeNode{
        .hash = 0x1_2345_6789 ^ (@as(u200, 1) << 39),
        .first_index = 2,
        .level = 8,
    };
    try testing.expectError(Error.NonZeroRoot, combine_tree_nodes(left_final, bad_lsb));
    try testing.expectError(Error.NonZeroRoot, combine_tree_nodes(left_final, bad_chunk));

    const exact_match = TreeNode{ .hash = 0x1_2345_6789, .first_index = 2, .level = 8 };
    const root = try combine_tree_nodes(left_final, exact_match);
    try testing.expectEqual(@as(u8, equihash_k), root.level);
    try testing.expectEqual(@as(u200, 0), root.hash);
}

test "compact target known vectors and boundary transitions" {
    // Canonical round-trips and sign-bit normalization transitions.
    try testing.expectEqual(@as(u32, 0), encode_target(0));
    try testing.expectEqual(@as(u32, 0x0101_0000), encode_target(1));
    try testing.expectEqual(@as(u32, 0x017f_0000), encode_target(0x7f));
    try testing.expectEqual(@as(u32, 0x0200_8000), encode_target(0x80));
    try testing.expectEqual(@as(u32, 0x027f_ff00), encode_target(0x7fff));
    try testing.expectEqual(@as(u32, 0x0300_8000), encode_target(0x8000));
    try testing.expectEqual(@as(u32, 0x037f_ffff), encode_target(0x7f_ffff));
    try testing.expectEqual(@as(u32, 0x0400_8000), encode_target(0x80_0000));
    try testing.expectEqual(@as(u32, 0x0400_8000), encode_target(0x80_0001));
    try testing.expectEqual(@as(u32, 0x1f07_ffff), encode_target(mainnet_pow_limit));
    try testing.expectEqual(@as(u32, 0x2007_ffff), encode_target(testnet_pow_limit));
    try testing.expectEqual(@as(u32, 0x2100_ffff), encode_target(std.math.maxInt(u256)));

    // Decode does not apply network PoW limits: valid u256 maxima succeed.
    try testing.expectEqual(@as(u256, 1), try decode_target(0x0101_0000));
    try testing.expectEqual(@as(u256, 1), try decode_target(0x0101_ffff));
    try testing.expectEqual(@as(u256, 0x80), try decode_target(0x0200_8000));
    try testing.expectEqual(@as(u256, 0x00ffff) << 208, try decode_target(0x1d00_ffff));
    try testing.expectEqual(@as(u256, 0x0404cb) << 192, try decode_target(0x1b04_04cb));
    try testing.expectEqual(@as(u256, 0x07ffff) << 232, try decode_target(0x2007_ffff));
    try testing.expectEqual(@as(u256, 0x7fffff) << 232, try decode_target(0x207f_ffff));
    try testing.expectEqual(@as(u256, 0x00ffff) << 240, try decode_target(0x2100_ffff));
    try testing.expectEqual(@as(u256, 0x0000ff) << 248, try decode_target(0x2200_00ff));

    // Reject zero, negative, and overflow compact targets.
    const zero_cases = [_]u32{
        0x0000_0000, 0x007f_ffff, 0x0080_0000, 0x0100_ffff,
        0x0180_ffff, 0x0200_00ff, 0x0300_0000, 0x0380_0000,
        0x0400_0000, 0x2080_0000, 0x2300_0000, 0xff00_0000,
    };
    for (zero_cases) |bits| {
        try testing.expectError(Error.ZeroTarget, decode_target(bits));
    }

    const neg_cases = [_]u32{
        0x0181_0000, 0x0280_0100, 0x0380_0001, 0x1f87_ffff,
        0x2080_0001, 0x2180_ffff, 0x2280_00ff, 0x2380_0001,
    };
    for (neg_cases) |bits| {
        try testing.expectError(Error.NegativeTarget, decode_target(bits));
    }

    const overflow_cases = [_]u32{
        0x2101_0000, 0x217f_ffff, 0x2200_0100, 0x227f_ffff, 0x2300_0001, 0xff7f_ffff,
    };
    for (overflow_cases) |bits| {
        try testing.expectError(Error.TargetOverflow, decode_target(bits));
    }
}

test "work and check_hash boundary transitions" {
    try testing.expectEqual(@as(u256, 0), work(0));
    try testing.expectEqual(@as(u256, 1) << 255, work(1));
    try testing.expectEqual(@as(u256, 1) << 254, work(3));
    try testing.expectEqual(@as(u256, 2), work((@as(u256, 1) << 255) - 1));
    try testing.expectEqual(@as(u256, 1), work(@as(u256, 1) << 255));
    try testing.expectEqual(@as(u256, 1), work(std.math.maxInt(u256) - 1));
    try testing.expectEqual(@as(u256, 1), work(std.math.maxInt(u256)));

    const bits: u32 = 0x1f07_ffff;
    const target = try decode_target(bits);
    var hash_eq: [32]u8 = undefined;
    var hash_hi: [32]u8 = undefined;
    std.mem.writeInt(u256, &hash_eq, target, .little);
    std.mem.writeInt(u256, &hash_hi, target + 1, .little);

    try check_hash(hash_eq, bits, target);
    try testing.expectError(Error.HashExceedsTarget, check_hash(hash_hi, bits, mainnet_pow_limit));
    try testing.expectError(Error.TargetExceedsLimit, check_hash([_]u8{0} ** 32, bits, target - 1));
    try testing.expectError(Error.TargetExceedsLimit, check_hash([_]u8{0} ** 32, bits, 0));
    try testing.expectError(Error.ZeroTarget, check_hash([_]u8{0} ** 32, 0, mainnet_pow_limit));

    // Reversed (big-endian) genesis hash must fail because check_hash expects raw digest order.
    var genesis_hash = test_double_sha256(mainnet_block_0[0..header_total_bytes]);
    try check_hash(genesis_hash, bits, mainnet_pow_limit);
    std.mem.reverse(u8, &genesis_hash);
    try testing.expectError(
        Error.HashExceedsTarget,
        check_hash(genesis_hash, bits, mainnet_pow_limit),
    );
}

test "seeded property tests for compact target and work" {
    var prng = std.Random.DefaultPrng.init(0x5a63_6173_6850_6f57);
    const random = prng.random();

    var step: u32 = 0;
    while (step < 4096) : (step += 1) {
        // Sample targets uniformly across all bit widths 1..256.
        const bit_width: u9 = @intCast(1 + (step % 256));
        const shift_down: u8 = @intCast(256 - bit_width);
        const raw: u256 = random.int(u256);
        const target: u256 = if (bit_width == 256)
            raw | (@as(u256, 1) << 255)
        else
            (raw >> shift_down) | (@as(u256, 1) << @intCast(bit_width - 1));

        const bits: u32 = encode_target(target);
        const decoded: u256 = try decode_target(bits);
        try testing.expect(decoded <= target);
        try testing.expectEqual(bits, encode_target(decoded));

        const expected_work: u256 = @intCast((@as(u257, 1) << 256) / (@as(u257, target) + 1));
        try testing.expectEqual(expected_work, work(target));
        if (target < std.math.maxInt(u256)) {
            try testing.expect(work(target) >= work(target + 1));
        }

        // Cross-check arbitrary compact bits against the independent wide-int oracle.
        const random_bits: u32 = random.int(u32);
        const ref_result = test_reference_decode_target(random_bits);
        const actual_result = decode_target(random_bits);
        if (ref_result) |expected_target| {
            const actual_target = try actual_result;
            try testing.expectEqual(expected_target, actual_target);
            try testing.expectEqual(actual_target, try decode_target(encode_target(actual_target)));
            var eq_hash: [32]u8 = undefined;
            std.mem.writeInt(u256, &eq_hash, actual_target, .little);
            try check_hash(eq_hash, random_bits, actual_target);
            if (actual_target < std.math.maxInt(u256)) {
                var hi_hash: [32]u8 = undefined;
                std.mem.writeInt(u256, &hi_hash, actual_target + 1, .little);
                try testing.expectError(
                    Error.HashExceedsTarget,
                    check_hash(hi_hash, random_bits, std.math.maxInt(u256)),
                );
            }
        } else |expected_err| {
            try testing.expectError(expected_err, actual_result);
        }
    }
}

test "seeded property tests for equihash decoding and malformed inputs" {
    var prng = std.Random.DefaultPrng.init(0x4571_7569_6861_7368);
    const random = prng.random();
    const genesis_prefix: *const [header_prefix_bytes]u8 = mainnet_block_0[0..header_prefix_bytes];
    const genesis_solution: *const [solution_bytes]u8 = mainnet_block_0[143..header_total_bytes];

    // Bit-packing round-trip, non-aligned truncations, and single-bit corruptions never panic.
    const edge_truncations = [_]u32{ 0, 1, 2, 3, 20, 21, 100, 672, 1340, 1341, 1342, 1343 };
    for (edge_truncations) |keep_bytes| {
        var truncated: [solution_bytes]u8 = [_]u8{0} ** solution_bytes;
        @memcpy(truncated[0..keep_bytes], genesis_solution[0..keep_bytes]);
        try testing.expect(std.meta.isError(verify_equihash(genesis_prefix, &truncated)));
    }

    var trial: u32 = 0;
    while (trial < 64) : (trial += 1) {
        var indices: [leaf_count]u32 = undefined;
        var pos: u32 = 0;
        while (pos < leaf_count) : (pos += 1) {
            indices[pos] = random.int(u32) & index_mask;
        }
        var packed_sol: [solution_bytes]u8 = undefined;
        var unpacked: [leaf_count]u32 = undefined;
        test_encode_indices(&indices, &packed_sol);
        decode_solution_indices(&packed_sol, &unpacked);
        try testing.expectEqualSlices(u32, &indices, &unpacked);

        // Random single-bit corruption of genesis solution must fail cleanly.
        var corrupted = genesis_solution.*;
        const byte_idx: u32 = random.uintLessThan(u32, solution_bytes);
        const mask: u8 = @as(u8, 1) << @intCast(random.uintLessThan(u8, 8));
        corrupted[byte_idx] ^= mask;
        try testing.expect(std.meta.isError(verify_equihash(genesis_prefix, &corrupted)));
    }

    // Strictly increasing distinct indices pass structural checks and fail on collision.
    var ordered_indices: [leaf_count]u32 = undefined;
    var val: u32 = 0;
    var pos: u32 = 0;
    while (pos < leaf_count) : (pos += 1) {
        val += 1 + random.uintLessThan(u32, 1024);
        ordered_indices[pos] = val;
    }
    var ordered_sol: [solution_bytes]u8 = undefined;
    test_encode_indices(&ordered_indices, &ordered_sol);
    try testing.expectError(Error.InvalidCollision, verify_equihash(genesis_prefix, &ordered_sol));
}

test "seeded property tests for distinctness merge sort oracle" {
    var prng = std.Random.DefaultPrng.init(0x4d65_7267_6553_6f72);
    const random = prng.random();

    var trial: u32 = 0;
    while (trial < 32) : (trial += 1) {
        // Build 512 distinct values, then shuffle via Fisher-Yates.
        var indices: [leaf_count]u32 = undefined;
        var pos: u32 = 0;
        while (pos < leaf_count) : (pos += 1) {
            indices[pos] = (pos * 4093 + trial * 17) & index_mask;
        }
        var shuffle_pos: u32 = leaf_count - 1;
        while (shuffle_pos > 0) : (shuffle_pos -= 1) {
            const swap_idx: u32 = random.uintLessThan(u32, shuffle_pos + 1);
            const tmp: u32 = indices[shuffle_pos];
            indices[shuffle_pos] = indices[swap_idx];
            indices[swap_idx] = tmp;
        }

        // Verify distinct array passes both check_distinct_indices and quadratic oracle.
        try check_distinct_indices(&indices);
        var a: u32 = 0;
        while (a < leaf_count) : (a += 1) {
            var b: u32 = a + 1;
            while (b < leaf_count) : (b += 1) {
                try testing.expect(indices[a] != indices[b]);
            }
        }

        // Inject a single duplicate at two random distinct positions and verify rejection.
        const dst: u32 = random.uintLessThan(u32, leaf_count);
        const src: u32 = (dst + 1 + random.uintLessThan(u32, leaf_count - 1)) % leaf_count;
        indices[dst] = indices[src];
        try testing.expectError(Error.DuplicateIndices, check_distinct_indices(&indices));
    }
}
