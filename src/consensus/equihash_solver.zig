//! Native, zero-heap, non-recursive bucketed Wagner solver for Zcash Equihash(200, 9).
//!
//! Uses a caller-owned `Workspace` (~259 MiB, allocated once at startup via `mmap`) with
//! 12-bit primary buckets (`4096`) and 8-bit local sub-buckets (`256`) per round, keeping
//! stack frames tiny (`< 16 KiB`) while producing canonical 1344-byte solutions verified
//! directly by `pow.verify_equihash`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const pow = @import("pow.zig");

pub const header_bytes: u32 = 1487;
pub const header_prefix_bytes: u32 = pow.header_prefix_bytes;
pub const solution_bytes: u32 = pow.solution_bytes;
pub const max_solutions_per_nonce: u32 = 8;

const equihash_n: u32 = pow.equihash_n;
const equihash_k: u32 = pow.equihash_k;
const collision_bits: u32 = 20;
const index_bits: u32 = 21;
const leaf_count: u32 = 512;
const blake_blocks: u32 = 1 << (collision_bits); // 2^20 digests -> 2^21 leaves
const bucket_bits: u32 = 12;
const num_buckets: u32 = 1 << bucket_bits;
const bucket_cap: u32 = 768;
const sub_buckets: u32 = 256;
const empty_slot: u16 = std.math.maxInt(u16);
const EquihashBlake2b = std.crypto.hash.blake2.Blake2b(400);

const personalization: [16]u8 = .{
    'Z', 'c', 'a', 's', 'h', 'P', 'o', 'W',
    200, 0,   0,   0,   9,   0,   0,   0,
};

const Word = [3]u64;

comptime {
    assert(header_bytes == header_prefix_bytes + 3 + solution_bytes);
    assert(equihash_n == 200 and equihash_k == 9);
    assert(num_buckets == 4096);
    assert(bucket_cap < (1 << 10));
    assert(leaf_count == (1 << equihash_k));
    assert(@sizeOf(Word) == 24);
    assert(EquihashBlake2b.digest_length == 50);
}

/// Caller-owned solver buffers (~259 MiB). Allocate once at startup (never on the stack).
pub const Workspace = struct {
    hashes: [2][num_buckets][bucket_cap]Word,
    links: [equihash_k][num_buckets][bucket_cap]u32,
    counts: [2][num_buckets]u16,
};

/// Result of a bounded nonce search over a 1487-byte public block header.
pub const MineResult = struct {
    found: bool,
    nonces_checked: u32,
    solutions_checked: u32,
    hash: c.Hash,
};

fn pack_link(bucket: u32, slot_a: u16, slot_b: u16) u32 {
    assert(bucket < num_buckets);
    assert(slot_a < bucket_cap and slot_b < bucket_cap);
    return (bucket << 20) | (@as(u32, slot_a) << 10) | @as(u32, slot_b);
}

fn unpack_bucket(link: u32) u16 {
    const b: u16 = @intCast(link >> 20);
    assert(b < num_buckets);
    assert(@as(u32, b) == (link >> 20));
    return b;
}

fn unpack_slot_a(link: u32) u16 {
    const s: u16 = @intCast((link >> 10) & 0x3ff);
    assert(s < bucket_cap);
    assert(s <= 1023);
    return s;
}

fn unpack_slot_b(link: u32) u16 {
    const s: u16 = @intCast(link & 0x3ff);
    assert(s < bucket_cap);
    assert(s <= 1023);
    return s;
}

fn init_blake2b(prefix: *const [header_prefix_bytes]u8) EquihashBlake2b {
    assert(prefix.len == header_prefix_bytes);
    var state = EquihashBlake2b.init(.{ .context = personalization });
    state.update(prefix);
    assert(EquihashBlake2b.digest_length == 50);
    return state;
}

fn insert_leaf(ws: *Workspace, leaf_idx: u32, leaf: *const [25]u8) void {
    assert(leaf_idx < (1 << index_bits));
    const bucket: usize = (@as(usize, leaf[0]) << 4) | (@as(usize, leaf[1]) >> 4);
    assert(bucket < num_buckets);
    const count = ws.counts[0][bucket];
    if (count >= bucket_cap) return;
    const w2 = std.mem.readInt(u64, leaf[1..9], .big);
    const w1 = std.mem.readInt(u64, leaf[9..17], .big);
    const w0 = std.mem.readInt(u64, leaf[17..25], .big);
    ws.hashes[0][bucket][count] = .{
        w0 << 4,
        (w1 << 4) | (w0 >> 60),
        (w2 << 4) | (w1 >> 60),
    };
    ws.links[0][bucket][count] = leaf_idx;
    ws.counts[0][bucket] = count + 1;
}

fn fill_round0(ws: *Workspace, base: *const EquihashBlake2b) void {
    @memset(&ws.counts[0], 0);
    var gen: u32 = 0;
    while (gen < blake_blocks) : (gen += 1) {
        var state = base.*;
        var idx_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &idx_le, gen, .little);
        state.update(&idx_le);
        var digest: [50]u8 = undefined;
        state.final(&digest);
        insert_leaf(ws, gen * 2, digest[0..25]);
        insert_leaf(ws, gen * 2 + 1, digest[25..50]);
    }
    assert(gen == blake_blocks);
    assert(ws.counts[0].len == num_buckets);
}

fn collide_bucket_mid(
    ws: *Workspace,
    round: u8,
    src_buf: u1,
    dst_buf: u1,
    bucket: u32,
) void {
    assert(round >= 1 and round <= 8);
    assert(bucket < num_buckets);
    const n: usize = ws.counts[src_buf][bucket];
    if (n < 2) return;
    const src_hashes = &ws.hashes[src_buf][bucket];
    var heads: [sub_buckets]u16 = @splat(empty_slot);
    var next: [bucket_cap]u16 = undefined;
    for (0..n) |i| {
        const sub: usize = @intCast(src_hashes[i][2] >> 56);
        next[i] = heads[sub];
        heads[sub] = @intCast(i);
    }
    for (0..sub_buckets) |sub| {
        var a = heads[sub];
        for (0..bucket_cap) |_| {
            if (a == empty_slot) break;
            const va = src_hashes[a];
            var b = next[a];
            for (0..bucket_cap) |_| {
                if (b == empty_slot) break;
                const vb = src_hashes[b];
                const x2 = va[2] ^ vb[2];
                const x1 = va[1] ^ vb[1];
                const x0 = va[0] ^ vb[0];
                if ((x2 | x1 | x0) != 0) {
                    const nb: usize = @intCast(x2 >> 44);
                    const dst_count = ws.counts[dst_buf][nb];
                    if (dst_count < bucket_cap) {
                        ws.hashes[dst_buf][nb][dst_count] = .{
                            x0 << 20,
                            (x1 << 20) | (x0 >> 44),
                            (x2 << 20) | (x1 >> 44),
                        };
                        ws.links[round][nb][dst_count] = pack_link(bucket, b, a);
                        ws.counts[dst_buf][nb] = dst_count + 1;
                    }
                }
                b = next[b];
            }
            a = next[a];
        }
    }
}

fn run_middle_round(ws: *Workspace, round: u8) void {
    assert(round >= 1 and round <= 8);
    const src_buf: u1 = @intCast((round - 1) & 1);
    const dst_buf: u1 = src_buf ^ 1;
    @memset(&ws.counts[dst_buf], 0);
    for (0..num_buckets) |bucket| {
        collide_bucket_mid(ws, round, src_buf, dst_buf, @intCast(bucket));
    }
    assert(src_buf != dst_buf);
}

const ExpandFrame = struct {
    level: u8,
    bucket: u16,
    slot: u16,
};

fn expand_indices(
    ws: *const Workspace,
    bucket: u16,
    slot_a: u16,
    slot_b: u16,
    out: *[leaf_count]u32,
) void {
    assert(bucket < num_buckets);
    assert(slot_a < bucket_cap and slot_b < bucket_cap);
    var stack: [12]ExpandFrame = undefined;
    var sp: usize = 0;
    stack[sp] = .{ .level = equihash_k - 1, .bucket = bucket, .slot = slot_b };
    sp += 1;
    stack[sp] = .{ .level = equihash_k - 1, .bucket = bucket, .slot = slot_a };
    sp += 1;
    var pos: usize = 0;
    for (0..1024) |_| {
        if (sp == 0) break;
        sp -= 1;
        const frame = stack[sp];
        const level_links = &ws.links[frame.level];
        const bucket_links = &level_links[frame.bucket];
        if (frame.level == 0) {
            out[pos] = bucket_links[frame.slot];
            pos += 1;
        } else {
            const link = bucket_links[frame.slot];
            const pb = unpack_bucket(link);
            stack[sp] = .{ .level = frame.level - 1, .bucket = pb, .slot = unpack_slot_b(link) };
            sp += 1;
            stack[sp] = .{ .level = frame.level - 1, .bucket = pb, .slot = unpack_slot_a(link) };
            sp += 1;
        }
    }
    assert(sp == 0);
    assert(pos == leaf_count);
}

fn canonicalize_tree(indices: *[leaf_count]u32) bool {
    var span: usize = 1;
    for (0..equihash_k) |_| {
        var base: usize = 0;
        while (base < leaf_count) : (base += 2 * span) {
            const left = indices[base];
            const right = indices[base + span];
            if (left == right) return false;
            if (left > right) {
                for (0..span) |k| {
                    const tmp = indices[base + k];
                    indices[base + k] = indices[base + span + k];
                    indices[base + span + k] = tmp;
                }
            }
        }
        span *= 2;
    }
    assert(span == leaf_count);
    assert(indices[0] < indices[leaf_count / 2]);
    return true;
}

fn has_distinct_indices(indices: *const [leaf_count]u32) bool {
    var sorted: [leaf_count]u32 = indices.*;
    const gaps = [_]usize{ 256, 128, 64, 32, 16, 8, 4, 2, 1 };
    for (gaps) |gap| {
        for (gap..leaf_count) |i| {
            const val = sorted[i];
            var j = i;
            for (0..leaf_count) |_| {
                if (j < gap or sorted[j - gap] <= val) break;
                sorted[j] = sorted[j - gap];
                j -= gap;
            }
            sorted[j] = val;
        }
    }
    for (0..leaf_count - 1) |i| {
        if (sorted[i] == sorted[i + 1]) return false;
        assert(sorted[i] < sorted[i + 1]);
    }
    assert(sorted[0] < sorted[leaf_count - 1]);
    return true;
}

/// Packs 512 canonical 21-bit indices MSB-first into a 1344-byte Zcash Equihash solution.
pub fn pack_solution(indices: *const [leaf_count]u32, out: *[solution_bytes]u8) void {
    assert(indices.len == leaf_count);
    assert(out.len == solution_bytes);
    @memset(out, 0);
    var bit_pos: usize = 0;
    for (indices) |idx_val| {
        assert(idx_val < (@as(u32, 1) << index_bits));
        var bit: u5 = 20;
        for (0..index_bits) |_| {
            if (((idx_val >> bit) & 1) != 0) {
                const byte_i = bit_pos >> 3;
                const shift: u3 = @intCast(7 - (bit_pos & 7));
                out[byte_i] |= @as(u8, 1) << shift;
            }
            bit_pos += 1;
            if (bit > 0) bit -= 1;
        }
    }
    assert(bit_pos == solution_bytes * 8);
}

fn try_emit_solution(
    ws: *const Workspace,
    prefix: *const [header_prefix_bytes]u8,
    bucket: u16,
    slot_a: u16,
    slot_b: u16,
    dst: *[solution_bytes]u8,
) bool {
    assert(bucket < num_buckets);
    var indices: [leaf_count]u32 = undefined;
    expand_indices(ws, bucket, slot_a, slot_b, &indices);
    if (!canonicalize_tree(&indices)) return false;
    if (!has_distinct_indices(&indices)) return false;
    pack_solution(&indices, dst);
    pow.verify_equihash(prefix, dst) catch return false;
    assert(dst.len == solution_bytes);
    return true;
}

fn collect_round9(
    ws: *const Workspace,
    prefix: *const [header_prefix_bytes]u8,
    solutions: [][solution_bytes]u8,
) u32 {
    assert(solutions.len > 0);
    var found: u32 = 0;
    const src_buf: u1 = 0;
    for (0..num_buckets) |bucket| {
        const n: usize = ws.counts[src_buf][bucket];
        if (n < 2) continue;
        const src_hashes = &ws.hashes[src_buf][bucket];
        var heads: [sub_buckets]u16 = @splat(empty_slot);
        var next: [bucket_cap]u16 = undefined;
        for (0..n) |i| {
            const sub: usize = @intCast(src_hashes[i][2] >> 56);
            next[i] = heads[sub];
            heads[sub] = @intCast(i);
        }
        for (0..sub_buckets) |sub| {
            var a = heads[sub];
            for (0..bucket_cap) |_| {
                if (a == empty_slot) break;
                const va = src_hashes[a][2];
                var b = next[a];
                for (0..bucket_cap) |_| {
                    if (b == empty_slot) break;
                    if (va == src_hashes[b][2]) {
                        if (try_emit_solution(
                            ws,
                            prefix,
                            @intCast(bucket),
                            b,
                            a,
                            &solutions[found],
                        )) {
                            found += 1;
                            if (found == solutions.len) return found;
                        }
                    }
                    b = next[b];
                }
                a = next[a];
            }
        }
    }
    assert(found <= solutions.len);
    return found;
}

/// Finds up to `solutions.len` valid Equihash(200, 9) solutions for `prefix`.
pub fn solve_nonce(
    ws: *Workspace,
    prefix: *const [header_prefix_bytes]u8,
    solutions: [][solution_bytes]u8,
) u32 {
    return solve_nonce_stop(ws, prefix, solutions, null);
}

fn solve_nonce_stop(
    ws: *Workspace,
    prefix: *const [header_prefix_bytes]u8,
    solutions: [][solution_bytes]u8,
    stop: ?*const std.atomic.Value(bool),
) u32 {
    assert(prefix.len == header_prefix_bytes);
    assert(solutions.len > 0 and solutions.len <= max_solutions_per_nonce);
    const base = init_blake2b(prefix);
    fill_round0(ws, &base);
    var round: u8 = 1;
    while (round <= 8) : (round += 1) {
        if (stop) |flag| {
            if (flag.load(.monotonic)) return 0;
        }
        run_middle_round(ws, round);
    }
    if (stop) |flag| {
        if (flag.load(.monotonic)) return 0;
    }
    const found = collect_round9(ws, prefix, solutions);
    assert(found <= solutions.len);
    return found;
}

/// Encodes compactSize(1344) + solution into `header[140..1487]` and checks `sha256d <= target`.
pub fn check_header_target(
    header: *[header_bytes]u8,
    solution: *const [solution_bytes]u8,
    target: u256,
) ?c.Hash {
    assert(target > 0);
    header[header_prefix_bytes] = 0xfd;
    header[header_prefix_bytes + 1] = 0x40;
    header[header_prefix_bytes + 2] = 0x05;
    @memcpy(header[header_prefix_bytes + 3 .. header_bytes], solution);
    const hash = c.sha256d(header);
    const hash_int = std.mem.readInt(u256, &hash, .little);
    assert(header.len == header_bytes);
    return if (hash_int <= target) hash else null;
}

/// Searches up to `max_nonces` nonces starting from `header[108..140]` until a valid
/// Equihash(200, 9) solution meets `target` (or `stop` becomes true).
pub fn mine_header(
    ws: *Workspace,
    header: *[header_bytes]u8,
    target: u256,
    max_nonces: u32,
    stop: ?*const std.atomic.Value(bool),
) MineResult {
    assert(target > 0);
    assert(max_nonces > 0);
    var sols: [max_solutions_per_nonce][solution_bytes]u8 = undefined;
    var checked_nonces: u32 = 0;
    var checked_sols: u32 = 0;
    var nonce_lo = std.mem.readInt(u64, header[108..116], .little);

    for (0..max_nonces) |_| {
        if (stop) |flag| {
            if (flag.load(.monotonic)) break;
        }
        std.mem.writeInt(u64, header[108..116], nonce_lo, .little);
        const count = solve_nonce_stop(ws, header[0..header_prefix_bytes], &sols, stop);
        checked_nonces += 1;
        for (0..count) |i| {
            checked_sols += 1;
            if (check_header_target(header, &sols[i], target)) |hash| {
                return .{
                    .found = true,
                    .nonces_checked = checked_nonces,
                    .solutions_checked = checked_sols,
                    .hash = hash,
                };
            }
        }
        nonce_lo +%= 1;
    }
    return .{
        .found = false,
        .nonces_checked = checked_nonces,
        .solutions_checked = checked_sols,
        .hash = c.zero,
    };
}

test "equihash_solver: canonicalize_tree, distinctness, and bit-packing round-trip" {
    const testing = std.testing;
    var indices: [leaf_count]u32 = undefined;
    for (0..leaf_count) |i| {
        indices[i] = @intCast((leaf_count - 1 - i) * 3 + 7);
    }
    try testing.expect(canonicalize_tree(&indices));
    try testing.expect(has_distinct_indices(&indices));
    try testing.expect(indices[0] < indices[1]);
    try testing.expect(indices[0] < indices[256]);

    var packed_sol: [solution_bytes]u8 = undefined;
    pack_solution(&indices, &packed_sol);
    // Re-pack with duplicate fails closed.
    var dup = indices;
    dup[17] = dup[16];
    try testing.expect(!has_distinct_indices(&dup));
    dup[1] = dup[0];
    try testing.expect(!canonicalize_tree(&dup));
}

test "equihash_solver: solves real Zcash Testnet header and passes pow.verify_equihash" {
    const testing = std.testing;
    const raw_block = @embedFile("../testdata/testnet/test-0.bin");
    var header: [header_bytes]u8 = undefined;
    @memcpy(&header, raw_block[0..header_bytes]);

    const ws = try testing.allocator.create(Workspace);
    defer testing.allocator.destroy(ws);

    // 1. Reproduce the real Testnet genesis Equihash(200, 9) solution and verify target.
    const bits = std.mem.readInt(u32, header[104..108], .little);
    const target = try pow.decode_target(bits);
    var sols: [max_solutions_per_nonce][solution_bytes]u8 = undefined;
    const count = solve_nonce(ws, header[0..header_prefix_bytes], &sols);
    try testing.expect(count >= 1);
    var met_genesis_target = false;
    for (0..count) |i| {
        try pow.verify_equihash(header[0..header_prefix_bytes], &sols[i]);
        if (check_header_target(&header, &sols[i], target) != null) met_genesis_target = true;
    }
    try testing.expect(met_genesis_target);

    // 2. Mine a fresh perturbed nonce and verify Equihash(200, 9) + target check end-to-end.
    header[108] ^= 0x5a;
    const easy_target: u256 = std.math.maxInt(u256) >> 1;
    const res = mine_header(ws, &header, easy_target, 8, null);
    try testing.expect(res.found);
    try testing.expect(res.solutions_checked >= 1);
    try pow.verify_equihash(
        header[0..header_prefix_bytes],
        header[header_prefix_bytes + 3 .. header_bytes],
    );
    try testing.expectEqual(res.hash, c.sha256d(&header));
    try testing.expect(std.mem.readInt(u256, &res.hash, .little) <= easy_target);
}
