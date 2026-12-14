//! Native deterministic systematic GF(2^16) Reed-Solomon codec for Zakura BPv1 W2.
//!
//! Provenance & Licenses:
//! - Mathematical scheme and bit-for-bit wire compatibility derived from `reed-solomon-simd`
//!   3.1.0 (`MIT AND BSD-3-Clause`, Anders Trier Olesen / Markus Laire, based on Leopard-RS by
//!   Christopher A. Taylor): GF(2^16) primitive polynomial `0x1002D`, 16-element Cantor basis,
//!   Artin-Schreier FFT/IFFT skew sequence, HighRate encoding transform, and split low/high-byte
//!   64-byte (and even-tail) shard lane layout.
//! - BPv1 W2 stripe parameter bounds (`max_k = 64`, `max_parity = 22`, `max_n = 86`,
//!   `max_shard_bytes = 65_536`) derived from `zakura-network/src/zakura/bpv1/profile.rs`
//!   (`MIT OR Apache-2.0`).
//! - Clean-room TigerStyle Zig implementation: zero heap allocation, zero recursion, caller-owned
//!   bounded `Workspace`, explicit error sets, fail-closed parity verification on restore.

const std = @import("std");
const assert = std.debug.assert;

/// Maximum source shards per stripe (`W2_STRIPE_K`).
pub const max_k: u32 = 64;

/// Maximum parity shards per stripe (`ceil(64 / 3) = 22`).
pub const max_parity: u32 = 22;

/// Maximum total coded shards per stripe (`max_k + max_parity`).
pub const max_n: u32 = max_k + max_parity;

/// Maximum shard byte length (`W2_S_MAX`).
pub const max_shard_bytes: u32 = 65_536;

/// Explicit fail-closed error set for encoding, verification, and erasure restoration.
pub const Error = error{
    InvalidParams,
    InvalidShardBytes,
    BufferLengthMismatch,
    NotEnoughShards,
    ParityMismatch,
    SingularMatrix,
};

const gf_bits: u32 = 16;
const gf_poly: u32 = 0x1002D;
const max_chunk: usize = 32; // next_pow2(max_parity)
const block_lanes: usize = 32;
const block_bytes: usize = block_lanes * 2;
const skew_bits: u32 = 6;
const skew_len: usize = 128; // covers max skew index 94 for k <= 64, chunk_size <= 32

/// Cantor basis vectors from `reed-solomon-simd` 3.1.0 (`src/engine.rs`, MIT AND BSD-3-Clause).
const cantor_basis = [gf_bits]u16{
    0x0001, 0xACCA, 0x3C0E, 0x163E, 0xC582, 0xED2E, 0x914C, 0x4012,
    0x6C98, 0x10D8, 0x6A72, 0xB900, 0xFDB8, 0xFB34, 0xFF38, 0x991E,
};

const cantor_to_poly_lut: [4][16]u16 = build_basis_lut(cantor_basis);
const poly_to_cantor_lut: [4][16]u16 = build_basis_lut(invert_cantor_basis());
const skew_vals: [skew_len]u16 = build_skew_vals();

/// Fixed, caller-owned bounded scratch workspace (~29 KiB) for GF(2^16) RS operations.
/// Initialize once in-place with `ws.init()` before calling `encode`, `verify`, or `restore`.
pub const Workspace = struct {
    initialized: bool = false,
    cached_k: u32 = 0,
    cached_r: u32 = 0,
    skew_lut: [skew_len][4][16]u16 = undefined,
    gen: [max_parity][max_k]u16 = undefined,
    aug: [max_parity][2 * max_parity]u16 = undefined,
    inv: [max_parity][max_parity]u16 = undefined,
    coef: [max_parity][max_k]u16 = undefined,
    acc: [max_chunk][block_lanes]u16 = undefined,
    tmp: [max_chunk][block_lanes]u16 = undefined,
    mul_lut: [4][16]u16 = undefined,

    /// Populates fixed nibble lookup tables in-place without stack copies or heap allocation.
    pub fn init(self: *Workspace) void {
        self.cached_k = 0;
        self.cached_r = 0;
        const skew_lut = &self.skew_lut;
        for (0..skew_len) |i| {
            build_mul_lut(skew_vals[i], &skew_lut[i]);
        }
        self.initialized = true;
        assert(self.initialized);
        assert(skew_lut[0][0][0] == 0);
    }

    /// Computes `n - k` systematic parity shards from `k` contiguous padded source shards.
    /// Compatible bit-for-bit with `reed-solomon-simd` 3.1.0 `encode(k, n - k, ...)`.
    pub fn encode(
        self: *Workspace,
        k: u32,
        n: u32,
        shard_bytes: u32,
        source: []const u8,
        parity: []u8,
    ) Error!void {
        assert(self.initialized);
        try validate_params(k, n, shard_bytes);
        const r = n - k;
        const sb: usize = shard_bytes;
        if (source.len != @as(usize, k) * sb or parity.len != @as(usize, r) * sb) {
            return error.BufferLengthMismatch;
        }
        const full_blocks = sb / block_bytes;
        const tail_bytes = sb % block_bytes;
        for (0..full_blocks) |b| {
            const off = b * block_bytes;
            self.encode_slice_block(k, r, sb, source, off, block_lanes);
            for (0..r) |p| {
                const dst = parity[p * sb + off .. p * sb + off + block_bytes];
                store_block(dst, &self.acc[p], block_lanes);
            }
        }
        if (tail_bytes > 0) {
            const off = full_blocks * block_bytes;
            const lanes = tail_bytes / 2;
            self.encode_slice_block(k, r, sb, source, off, lanes);
            for (0..r) |p| {
                const dst = parity[p * sb + off .. p * sb + off + tail_bytes];
                store_block(dst, &self.acc[p], lanes);
            }
        }
        assert(full_blocks * block_bytes + tail_bytes == sb);
    }

    /// Verifies that `parity` matches the systematic RS codeword for `source` byte-for-byte.
    pub fn verify(
        self: *Workspace,
        k: u32,
        n: u32,
        shard_bytes: u32,
        source: []const u8,
        parity: []const u8,
    ) Error!void {
        assert(self.initialized);
        try validate_params(k, n, shard_bytes);
        const r = n - k;
        const sb: usize = shard_bytes;
        if (source.len != @as(usize, k) * sb or parity.len != @as(usize, r) * sb) {
            return error.BufferLengthMismatch;
        }
        const full_blocks = sb / block_bytes;
        const tail_bytes = sb % block_bytes;
        for (0..full_blocks) |b| {
            const off = b * block_bytes;
            self.encode_slice_block(k, r, sb, source, off, block_lanes);
            for (0..r) |p| {
                const got = parity[p * sb + off .. p * sb + off + block_bytes];
                if (!equal_block(got, &self.acc[p], block_lanes)) return error.ParityMismatch;
            }
        }
        if (tail_bytes > 0) {
            const off = full_blocks * block_bytes;
            const lanes = tail_bytes / 2;
            self.encode_slice_block(k, r, sb, source, off, lanes);
            for (0..r) |p| {
                const got = parity[p * sb + off .. p * sb + off + tail_bytes];
                if (!equal_block(got, &self.acc[p], lanes)) return error.ParityMismatch;
            }
        }
        assert(full_blocks * block_bytes + tail_bytes == sb);
    }

    /// Restores missing source and parity shards in-place within `shards` (`n * shard_bytes`),
    /// re-encodes parity from the restored sources, and verifies all present parity shards.
    /// Fails closed on corruption (`error.ParityMismatch`), zeroing any non-present slots.
    pub fn restore(
        self: *Workspace,
        k: u32,
        n: u32,
        shard_bytes: u32,
        shards: []u8,
        present: []const bool,
    ) Error!void {
        assert(self.initialized);
        try validate_params(k, n, shard_bytes);
        const r = n - k;
        const sb: usize = shard_bytes;
        if (shards.len != @as(usize, n) * sb or present.len != @as(usize, n)) {
            return error.BufferLengthMismatch;
        }

        var miss_src: [max_parity]u32 = undefined;
        var use_par: [max_parity]u32 = undefined;
        const plan = try plan_restore(k, r, present, &miss_src, &use_par);
        errdefer zero_missing(n, sb, shards, present);

        if (plan.missing_sources > 0) {
            self.ensure_generator(k, r);
            try self.invert_submatrix(plan.missing_sources, &miss_src, &use_par);
            self.compute_restore_coeffs(k, plan.missing_sources, &use_par, present);
            self.restore_missing_sources(
                k,
                sb,
                shards,
                present,
                plan.missing_sources,
                &miss_src,
                &use_par,
            );
        }

        try self.verify_and_fill_parity(k, r, sb, shards, present);
        assert(plan.missing_sources <= r);
    }

    fn encode_slice_block(
        self: *Workspace,
        k: u32,
        r: u32,
        shard_bytes: usize,
        source: []const u8,
        byte_off: usize,
        lanes: usize,
    ) void {
        assert(k >= 1 and k <= max_k);
        assert(r >= 1 and r <= max_parity and r <= k);
        assert(lanes >= 1 and lanes <= block_lanes);

        const chunk_size = next_pow2_u32(r);
        const first_count = @min(k, chunk_size);
        load_chunk(&self.acc, source, shard_bytes, 0, first_count, chunk_size, byte_off, lanes);
        self.ifft_chunk(&self.acc, chunk_size, first_count, chunk_size, lanes);

        var chunk_start: u32 = chunk_size;
        while (chunk_start < k) : (chunk_start += chunk_size) {
            const count = @min(chunk_size, k - chunk_start);
            load_chunk(
                &self.tmp,
                source,
                shard_bytes,
                chunk_start,
                count,
                chunk_size,
                byte_off,
                lanes,
            );
            self.ifft_chunk(&self.tmp, chunk_size, count, chunk_start + chunk_size, lanes);
            xor_chunk(&self.acc, &self.tmp, chunk_size, lanes);
        }

        self.fft_chunk(&self.acc, chunk_size, r, lanes);
    }

    fn ifft_chunk(
        self: *const Workspace,
        buf: *[max_chunk][block_lanes]u16,
        size: u32,
        truncated: u32,
        skew_delta: u32,
        lanes: usize,
    ) void {
        assert(size >= 1 and size <= max_chunk and (size & (size - 1)) == 0);
        assert(truncated <= size and lanes >= 1 and lanes <= block_lanes);

        var dist: u32 = 1;
        while (dist < size) : (dist <<= 1) {
            var r_pos: u32 = 0;
            while (r_pos < truncated) : (r_pos += dist * 2) {
                const skew_idx = r_pos + dist + skew_delta - 1;
                assert(skew_idx < skew_len);
                const has_mul = skew_vals[skew_idx] != 0;
                const lut = &self.skew_lut[skew_idx];
                for (r_pos..r_pos + dist) |i| {
                    const a = &buf[i];
                    const b = &buf[i + dist];
                    for (0..lanes) |lane| {
                        const bv = b[lane] ^ a[lane];
                        b[lane] = bv;
                        if (has_mul) a[lane] ^= apply_lut(lut, bv);
                    }
                }
            }
        }
    }

    fn fft_chunk(
        self: *const Workspace,
        buf: *[max_chunk][block_lanes]u16,
        size: u32,
        truncated: u32,
        lanes: usize,
    ) void {
        assert(size >= 1 and size <= max_chunk and (size & (size - 1)) == 0);
        assert(truncated <= size and lanes >= 1 and lanes <= block_lanes);

        var dist: u32 = size >> 1;
        while (dist > 0) : (dist >>= 1) {
            var r_pos: u32 = 0;
            while (r_pos < truncated) : (r_pos += dist * 2) {
                const skew_idx = r_pos + dist - 1;
                assert(skew_idx < skew_len);
                const has_mul = skew_vals[skew_idx] != 0;
                const lut = &self.skew_lut[skew_idx];
                for (r_pos..r_pos + dist) |i| {
                    const a = &buf[i];
                    const b = &buf[i + dist];
                    for (0..lanes) |lane| {
                        var av = a[lane];
                        if (has_mul) {
                            av ^= apply_lut(lut, b[lane]);
                            a[lane] = av;
                        }
                        b[lane] ^= av;
                    }
                }
            }
        }
    }

    fn ensure_generator(self: *Workspace, k: u32, r: u32) void {
        assert(k >= 1 and k <= max_k);
        assert(r >= 1 and r <= max_parity and r <= k);
        if (self.cached_k == k and self.cached_r == r) return;

        const chunk_size = next_pow2_u32(r);
        var s_base: u32 = 0;
        while (s_base < k) : (s_base += block_lanes) {
            const lanes: usize = @min(block_lanes, k - s_base);
            zero_chunk(&self.acc, chunk_size, lanes);

            var chunk_start: u32 = 0;
            while (chunk_start < k) : (chunk_start += chunk_size) {
                const count = @min(chunk_size, k - chunk_start);
                if (chunk_start + count <= s_base or chunk_start >= s_base + lanes) continue;
                zero_chunk(&self.tmp, chunk_size, lanes);
                for (0..count) |row| {
                    const s = chunk_start + @as(u32, @intCast(row));
                    if (s >= s_base and s < s_base + lanes) {
                        self.tmp[row][s - s_base] = 1;
                    }
                }
                self.ifft_chunk(&self.tmp, chunk_size, count, chunk_start + chunk_size, lanes);
                xor_chunk(&self.acc, &self.tmp, chunk_size, lanes);
            }

            self.fft_chunk(&self.acc, chunk_size, r, lanes);
            for (0..r) |p| {
                for (0..lanes) |l| {
                    self.gen[p][s_base + l] = self.acc[p][l];
                }
            }
        }

        self.cached_k = k;
        self.cached_r = r;
    }

    fn invert_submatrix(
        self: *Workspace,
        m: u32,
        miss_src: *const [max_parity]u32,
        use_par: *const [max_parity]u32,
    ) Error!void {
        assert(m >= 1 and m <= max_parity);
        const dim: usize = m;
        const width = dim * 2;
        const gen = &self.gen;
        const aug = &self.aug;
        const inv = &self.inv;
        for (0..dim) |row| {
            for (0..dim) |col| {
                aug[row][col] = gen[use_par[row]][miss_src[col]];
                aug[row][dim + col] = if (row == col) 1 else 0;
            }
        }

        for (0..dim) |col| {
            var pivot = col;
            while (pivot < dim and aug[pivot][col] == 0) : (pivot += 1) {}
            if (pivot == dim) return error.SingularMatrix;
            if (pivot != col) {
                for (col..width) |c| {
                    const saved = aug[col][c];
                    aug[col][c] = aug[pivot][c];
                    aug[pivot][c] = saved;
                }
            }
            const inv_p = gf_inv(aug[col][col]);
            for (col..width) |c| {
                aug[col][c] = gf_mul(aug[col][c], inv_p);
            }
            for (0..dim) |row| {
                if (row == col) continue;
                const factor = aug[row][col];
                if (factor == 0) continue;
                for (col..width) |c| {
                    aug[row][c] ^= gf_mul(factor, aug[col][c]);
                }
            }
        }

        for (0..dim) |row| {
            assert(aug[row][row] == 1);
            for (0..dim) |col| {
                inv[row][col] = aug[row][dim + col];
            }
        }
    }

    fn compute_restore_coeffs(
        self: *Workspace,
        k: u32,
        m: u32,
        use_par: *const [max_parity]u32,
        present: []const bool,
    ) void {
        assert(k >= 1 and k <= max_k);
        assert(m >= 1 and m <= max_parity);
        const gen = &self.gen;
        const inv = &self.inv;
        const coef = &self.coef;
        for (0..m) |j| {
            for (0..k) |s| {
                if (!present[s]) {
                    coef[j][s] = 0;
                    continue;
                }
                var sum: u16 = 0;
                for (0..m) |i| {
                    sum ^= gf_mul(inv[j][i], gen[use_par[i]][s]);
                }
                coef[j][s] = sum;
            }
        }
    }

    fn restore_missing_sources(
        self: *Workspace,
        k: u32,
        shard_bytes: usize,
        shards: []u8,
        present: []const bool,
        m: u32,
        miss_src: *const [max_parity]u32,
        use_par: *const [max_parity]u32,
    ) void {
        assert(m >= 1 and m <= max_parity);
        assert(shard_bytes >= 2 and (shard_bytes & 1) == 0);
        const coef = &self.coef;
        const inv = &self.inv;
        const mul_lut = &self.mul_lut;
        for (0..m) |j| {
            const dst_idx: usize = miss_src[j];
            const dst = shards[dst_idx * shard_bytes .. (dst_idx + 1) * shard_bytes];
            @memset(dst, 0);
            for (0..k) |s| {
                if (!present[s]) continue;
                const c = coef[j][s];
                if (c == 0) continue;
                build_mul_lut(c, mul_lut);
                const src = shards[s * shard_bytes .. (s + 1) * shard_bytes];
                mul_add_shard(dst, src, mul_lut);
            }
            for (0..m) |i| {
                const c = inv[j][i];
                if (c == 0) continue;
                build_mul_lut(c, mul_lut);
                const par_idx: usize = @as(usize, k) + @as(usize, use_par[i]);
                const src = shards[par_idx * shard_bytes .. (par_idx + 1) * shard_bytes];
                mul_add_shard(dst, src, mul_lut);
            }
        }
    }

    fn verify_and_fill_parity(
        self: *Workspace,
        k: u32,
        r: u32,
        shard_bytes: usize,
        shards: []u8,
        present: []const bool,
    ) Error!void {
        assert(k >= 1 and k <= max_k);
        assert(r >= 1 and r <= max_parity);
        const source = shards[0 .. @as(usize, k) * shard_bytes];
        const parity = shards[@as(usize, k) * shard_bytes ..];
        const full_blocks = shard_bytes / block_bytes;
        const tail_bytes = shard_bytes % block_bytes;

        for (0..full_blocks) |b| {
            const off = b * block_bytes;
            self.encode_slice_block(k, r, shard_bytes, source, off, block_lanes);
            for (0..r) |p| {
                const dst = parity[p * shard_bytes + off .. p * shard_bytes + off + block_bytes];
                if (present[k + p]) {
                    if (!equal_block(dst, &self.acc[p], block_lanes)) return error.ParityMismatch;
                } else {
                    store_block(dst, &self.acc[p], block_lanes);
                }
            }
        }
        if (tail_bytes > 0) {
            const off = full_blocks * block_bytes;
            const lanes = tail_bytes / 2;
            self.encode_slice_block(k, r, shard_bytes, source, off, lanes);
            for (0..r) |p| {
                const dst = parity[p * shard_bytes + off .. p * shard_bytes + off + tail_bytes];
                if (present[k + p]) {
                    if (!equal_block(dst, &self.acc[p], lanes)) return error.ParityMismatch;
                } else {
                    store_block(dst, &self.acc[p], lanes);
                }
            }
        }
    }
};

const RestorePlan = struct {
    missing_sources: u32,
};

fn plan_restore(
    k: u32,
    r: u32,
    present: []const bool,
    miss_src: *[max_parity]u32,
    use_par: *[max_parity]u32,
) Error!RestorePlan {
    assert(present.len == @as(usize, k) + @as(usize, r));
    var present_total: u32 = 0;
    var missing_sources: u32 = 0;
    for (0..k) |s| {
        if (present[s]) {
            present_total += 1;
        } else {
            if (missing_sources >= r) return error.NotEnoughShards;
            miss_src[missing_sources] = @intCast(s);
            missing_sources += 1;
        }
    }
    var used_parities: u32 = 0;
    for (0..r) |p| {
        if (present[k + p]) {
            present_total += 1;
            if (used_parities < missing_sources) {
                use_par[used_parities] = @intCast(p);
                used_parities += 1;
            }
        }
    }
    if (present_total < k) return error.NotEnoughShards;
    assert(used_parities == missing_sources);
    return .{ .missing_sources = missing_sources };
}

fn validate_params(k: u32, n: u32, shard_bytes: u32) Error!void {
    if (k == 0 or k > max_k) return error.InvalidParams;
    if (n <= k or n > max_n) return error.InvalidParams;
    const r = n - k;
    if (r > max_parity or r > k) return error.InvalidParams;
    if (shard_bytes == 0 or shard_bytes > max_shard_bytes or (shard_bytes & 1) != 0) {
        return error.InvalidShardBytes;
    }
    assert(k >= 1 and k <= max_k);
    assert(r >= 1 and r <= max_parity and r <= k);
}

fn zero_missing(n: u32, shard_bytes: usize, shards: []u8, present: []const bool) void {
    assert(present.len == @as(usize, n));
    assert(shards.len == @as(usize, n) * shard_bytes);
    for (0..n) |i| {
        if (!present[i]) {
            @memset(shards[i * shard_bytes .. (i + 1) * shard_bytes], 0);
        }
    }
}

fn next_pow2_u32(v: u32) u32 {
    assert(v >= 1 and v <= max_parity);
    const out = std.math.ceilPowerOfTwoAssert(u32, v);
    assert(out >= v and out <= max_chunk);
    return out;
}

fn load_chunk(
    buf: *[max_chunk][block_lanes]u16,
    data: []const u8,
    shard_bytes: usize,
    start_shard: u32,
    count: u32,
    chunk_size: u32,
    byte_off: usize,
    lanes: usize,
) void {
    assert(count <= chunk_size and chunk_size <= max_chunk);
    assert(lanes >= 1 and lanes <= block_lanes);
    for (0..count) |row| {
        const idx: usize = @as(usize, start_shard) + row;
        const base = idx * shard_bytes + byte_off;
        for (0..lanes) |lane| {
            const lo: u16 = data[base + lane];
            const hi: u16 = data[base + lanes + lane];
            buf[row][lane] = lo | (hi << 8);
        }
    }
    for (count..chunk_size) |row| {
        @memset(buf[row][0..lanes], 0);
    }
}

fn zero_chunk(buf: *[max_chunk][block_lanes]u16, rows: u32, lanes: usize) void {
    assert(rows <= max_chunk);
    assert(lanes >= 1 and lanes <= block_lanes);
    for (0..rows) |row| {
        @memset(buf[row][0..lanes], 0);
    }
}

fn xor_chunk(
    dst: *[max_chunk][block_lanes]u16,
    src: *const [max_chunk][block_lanes]u16,
    rows: u32,
    lanes: usize,
) void {
    assert(rows <= max_chunk);
    assert(lanes >= 1 and lanes <= block_lanes);
    for (0..rows) |row| {
        for (0..lanes) |lane| {
            dst[row][lane] ^= src[row][lane];
        }
    }
}

fn store_block(dst: []u8, vals: *const [block_lanes]u16, lanes: usize) void {
    assert(lanes >= 1 and lanes <= block_lanes);
    assert(dst.len == lanes * 2);
    for (0..lanes) |lane| {
        const v = vals[lane];
        dst[lane] = @truncate(v);
        dst[lanes + lane] = @truncate(v >> 8);
    }
}

fn equal_block(got: []const u8, vals: *const [block_lanes]u16, lanes: usize) bool {
    assert(lanes >= 1 and lanes <= block_lanes);
    assert(got.len == lanes * 2);
    for (0..lanes) |lane| {
        const v = vals[lane];
        if (got[lane] != @as(u8, @truncate(v))) return false;
        if (got[lanes + lane] != @as(u8, @truncate(v >> 8))) return false;
    }
    return true;
}

fn mul_add_shard(dst: []u8, src: []const u8, lut: *const [4][16]u16) void {
    assert(dst.len == src.len);
    assert(dst.len >= 2 and (dst.len & 1) == 0);
    const full_blocks = dst.len / block_bytes;
    const tail_bytes = dst.len % block_bytes;
    for (0..full_blocks) |b| {
        const off = b * block_bytes;
        mul_add_block(dst[off .. off + block_bytes], src[off .. off + block_bytes], lut, 32);
    }
    if (tail_bytes > 0) {
        const off = full_blocks * block_bytes;
        mul_add_block(
            dst[off .. off + tail_bytes],
            src[off .. off + tail_bytes],
            lut,
            tail_bytes / 2,
        );
    }
}

fn mul_add_block(dst: []u8, src: []const u8, lut: *const [4][16]u16, lanes: usize) void {
    assert(lanes >= 1 and lanes <= block_lanes);
    assert(dst.len == lanes * 2 and src.len == lanes * 2);
    for (0..lanes) |lane| {
        const lo: u16 = src[lane];
        const hi: u16 = src[lanes + lane];
        const prod = apply_lut(lut, lo | (hi << 8));
        dst[lane] ^= @truncate(prod);
        dst[lanes + lane] ^= @truncate(prod >> 8);
    }
}

fn apply_lut(lut: *const [4][16]u16, x: u16) u16 {
    assert(lut[0][0] == 0);
    assert(lut[3][0] == 0);
    return lut[0][x & 0xF] ^
        lut[1][(x >> 4) & 0xF] ^
        lut[2][(x >> 8) & 0xF] ^
        lut[3][x >> 12];
}

fn build_mul_lut(coeff: u16, out: *[4][16]u16) void {
    if (coeff == 0) {
        for (0..4) |nib| @memset(&out[nib], 0);
        assert(out[0][1] == 0);
        assert(out[3][15] == 0);
        return;
    }
    for (0..4) |nib| {
        const shift: u4 = @intCast(nib * 4);
        const b0 = gf_mul(coeff, @as(u16, 1) << shift);
        const b1 = gf_mul(coeff, @as(u16, 2) << shift);
        const b2 = gf_mul(coeff, @as(u16, 4) << shift);
        const b3 = gf_mul(coeff, @as(u16, 8) << shift);
        out[nib][0] = 0;
        out[nib][1] = b0;
        out[nib][2] = b1;
        out[nib][3] = b0 ^ b1;
        for (0..4) |i| out[nib][4 + i] = out[nib][i] ^ b2;
        for (0..8) |i| out[nib][8 + i] = out[nib][i] ^ b3;
    }
    assert(out[0][0] == 0);
    assert(out[0][1] == coeff);
}

fn gf_poly_mul(a: u16, b: u16) u16 {
    var x: u32 = a;
    var y: u32 = b;
    var acc: u32 = 0;
    for (0..gf_bits) |_| {
        if ((y & 1) != 0) acc ^= x;
        y >>= 1;
        x <<= 1;
        if ((x & (@as(u32, 1) << gf_bits)) != 0) x ^= gf_poly;
    }
    assert(acc < (@as(u32, 1) << gf_bits));
    assert(y == 0);
    return @intCast(acc);
}

fn gf_poly_inv(a: u16) u16 {
    assert(a != 0);
    // Fermat's Little Theorem in GF(2^16): a^(2^16 - 2) = prod_{i=1..15} a^(2^i).
    var sq = gf_poly_mul(a, a);
    var acc = sq;
    for (0..gf_bits - 2) |_| {
        sq = gf_poly_mul(sq, sq);
        acc = gf_poly_mul(acc, sq);
    }
    assert(gf_poly_mul(a, acc) == 1);
    return acc;
}

fn gf_mul(a: u16, b: u16) u16 {
    const pa = apply_lut(&cantor_to_poly_lut, a);
    const pb = apply_lut(&cantor_to_poly_lut, b);
    const out = apply_lut(&poly_to_cantor_lut, gf_poly_mul(pa, pb));
    assert((a != 0 and b != 0) or out == 0);
    assert((a == 0 or b == 0) or out != 0);
    return out;
}

fn gf_inv(a: u16) u16 {
    assert(a != 0);
    const pa = apply_lut(&cantor_to_poly_lut, a);
    const inv = apply_lut(&poly_to_cantor_lut, gf_poly_inv(pa));
    assert(inv != 0);
    return inv;
}

fn invert_cantor_basis() [gf_bits]u16 {
    @setEvalBranchQuota(50_000);
    var cols = cantor_basis;
    var inv: [gf_bits]u16 = undefined;
    for (0..gf_bits) |i| inv[i] = @as(u16, 1) << @intCast(i);

    for (0..gf_bits) |bit| {
        const mask: u16 = @as(u16, 1) << @intCast(bit);
        var pivot = bit;
        while (pivot < gf_bits and (cols[pivot] & mask) == 0) : (pivot += 1) {}
        assert(pivot < gf_bits);
        if (pivot != bit) {
            const sc = cols[bit];
            cols[bit] = cols[pivot];
            cols[pivot] = sc;
            const si = inv[bit];
            inv[bit] = inv[pivot];
            inv[pivot] = si;
        }
        for (0..gf_bits) |other| {
            if (other != bit and (cols[other] & mask) != 0) {
                cols[other] ^= cols[bit];
                inv[other] ^= inv[bit];
            }
        }
    }
    for (0..gf_bits) |i| {
        assert(cols[i] == (@as(u16, 1) << @intCast(i)));
    }
    return inv;
}

fn build_basis_lut(basis: [gf_bits]u16) [4][16]u16 {
    var lut: [4][16]u16 = undefined;
    for (0..4) |nib| {
        const base = nib * 4;
        lut[nib][0] = 0;
        lut[nib][1] = basis[base];
        lut[nib][2] = basis[base + 1];
        lut[nib][3] = basis[base] ^ basis[base + 1];
        for (0..4) |i| lut[nib][4 + i] = lut[nib][i] ^ basis[base + 2];
        for (0..8) |i| lut[nib][8 + i] = lut[nib][i] ^ basis[base + 3];
    }
    assert(lut[0][0] == 0);
    assert(lut[0][1] == basis[0]);
    return lut;
}

fn build_skew_vals() [skew_len]u16 {
    @setEvalBranchQuota(100_000);
    var skew = [_]u16{0} ** skew_len;
    var temp: [skew_bits]u16 = undefined;
    for (0..skew_bits) |i| {
        temp[i] = @as(u16, 1) << @intCast(i + 1);
    }

    for (0..skew_bits) |m| {
        const step: usize = @as(usize, 1) << @intCast(m + 1);
        skew[(@as(usize, 1) << @intCast(m)) - 1] = 0;
        for (m..skew_bits) |i| {
            const s: usize = @as(usize, 1) << @intCast(i + 1);
            var j: usize = (@as(usize, 1) << @intCast(m)) - 1;
            while (j < s) : (j += step) {
                skew[j + s] = skew[j] ^ temp[i];
            }
        }
        const inv_m = gf_inv(gf_mul(temp[m], temp[m] ^ 1));
        for (m + 1..skew_bits) |i| {
            temp[i] = gf_mul(gf_mul(temp[i], temp[i] ^ 1), inv_m);
        }
    }
    assert(skew[0] == 0);
    assert(skew[1] == 0);
    assert(skew[2] != 0);
    return skew;
}

comptime {
    assert(max_k == 64);
    assert(max_parity == 22);
    assert(max_n == 86);
    assert(max_shard_bytes == 65_536);
    assert(@sizeOf(Workspace) <= 32 * 1024);
    assert(apply_lut(&cantor_to_poly_lut, 1) == 1);
    assert(apply_lut(&poly_to_cantor_lut, 1) == 1);
    for (0..gf_bits) |b| {
        const unit: u16 = @as(u16, 1) << @intCast(b);
        assert(apply_lut(&poly_to_cantor_lut, apply_lut(&cantor_to_poly_lut, unit)) == unit);
    }
    // Artin-Schreier Cantor basis invariant: v_1^2 + v_1 = 1 => v_1 * (v_1 + 1) == 1.
    assert(gf_mul(2, 3) == 1);
}

const testing = std.testing;

test "GF(2^16) Cantor-basis field invariants and nibble LUT equivalence" {
    var prng = std.Random.DefaultPrng.init(0x5A4B_2026_0001);
    const rand = prng.random();
    var lut: [4][16]u16 = undefined;
    for (0..256) |_| {
        const a = rand.int(u16);
        const b = rand.int(u16);
        const c = rand.int(u16);
        try testing.expectEqual(gf_mul(a, b), gf_mul(b, a));
        try testing.expectEqual(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
        build_mul_lut(a, &lut);
        try testing.expectEqual(gf_mul(a, b), apply_lut(&lut, b));
        if (a != 0) {
            try testing.expectEqual(@as(u16, 1), gf_mul(a, gf_inv(a)));
        }
    }
}

test "Workspace encode, verify, and restore smoke roundtrip" {
    var ws: Workspace = undefined;
    ws.init();

    const k: u32 = 5;
    const n: u32 = 7;
    const sb: u32 = 70; // 64-byte full block + 6-byte even tail
    var orig: [n * sb]u8 = undefined;
    for (0..k * sb) |i| orig[i] = @truncate((i * 37 + 11) ^ (i >> 3));

    try ws.encode(k, n, sb, orig[0 .. k * sb], orig[k * sb ..]);
    try ws.verify(k, n, sb, orig[0 .. k * sb], orig[k * sb ..]);

    var work = orig;
    var present = [_]bool{ true, false, true, false, true, true, true };
    @memset(work[1 * sb .. 2 * sb], 0xEE);
    @memset(work[3 * sb .. 4 * sb], 0xDD);
    try ws.restore(k, n, sb, &work, &present);
    try testing.expectEqualSlices(u8, &orig, &work);

    // Flip 1 bit in a parity shard and confirm fail-closed ParityMismatch.
    work[6 * sb + 67] ^= 0x01;
    try testing.expectError(
        error.ParityMismatch,
        ws.verify(k, n, sb, work[0 .. k * sb], work[k * sb ..]),
    );
}
