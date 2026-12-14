//! Fast Vesta batch point decompression and GLV batch-affine dynamic MSM.
//!
//! Operates entirely in caller-owned `MsmScratch` memory (zero heap, minimal stack
//! frames for Debug builds) and preserves exact Vesta curve equations and canonical
//! encoding rules.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");
const vesta = @import("vesta.zig");
const vf = @import("vesta_fixed.zig");
const glv = @import("vesta_glv.zig");

pub const Fp = pallas.Fp;
pub const Fq = pallas.Fq;
pub const Point = vesta.Point;
pub const Affine = vf.Affine;
pub const Error = vesta.Error;

pub const max_dyn_terms: usize = 16_384;
const max_buckets: usize = 2048;
const batch_cap: usize = 512;
const defer_cap: usize = 1024;
const used_words: usize = max_buckets / 64;

const BatchAction = enum(u8) { copy_rhs, keep_acc, set_identity, add, double };

comptime {
    assert(max_buckets == 2048);
    assert(batch_cap == 512);
    assert(defer_cap == 1024);
    assert(used_words == 32);
    assert(max_dyn_terms <= vesta.msm_terms_max);
}

/// Caller-owned dynamic MSM scratch (embedded inside `halo2.Workspace`, zero stack usage).
pub const MsmScratch = struct {
    glv_lo: [max_dyn_terms][2]u64 = undefined,
    glv_hi: [max_dyn_terms][2]u64 = undefined,
    phi_x: [max_dyn_terms]Fq = undefined,
    glv_flags: [max_dyn_terms]u8 = undefined,
    buckets: [max_buckets]Affine = undefined,
    acc_batch: [batch_cap]Affine = undefined,
    rhs_batch: [batch_cap]Affine = undefined,
    diffs: [batch_cap]Fq = undefined,
    prods: [batch_cap + 1]Fq = undefined,
    actions: [batch_cap]BatchAction = undefined,
    slot_batch: [batch_cap]u16 = undefined,
    defer_pt: [defer_cap]Affine = undefined,
    defer_slot: [defer_cap]u16 = undefined,
    used: [used_words]u64 = undefined,
    batch_len: usize = 0,
    defer_len: usize = 0,
};

fn write_le_u64x4(limbs: [4]u64) [32]u8 {
    var out: [32]u8 = undefined;
    inline for (0..4) |i| {
        std.mem.writeInt(u64, out[i * 8 ..][0..8], limbs[i], .little);
    }
    assert(std.mem.readInt(u64, out[0..8], .little) == limbs[0]);
    assert((out[31] & 0x80) == 0);
    return out;
}

/// Decodes 8 canonical non-identity compressed Vesta points using 8-wide SIMD `sqrt_x8`.
pub fn decode_affine_batch8(
    raw: *const [8 * 32]u8,
    out_pts: *[8]Affine,
    out_y_bytes: *[8][32]u8,
) Error!void {
    var xs: [8]Fq = undefined;
    var rhs: [8]Fq = undefined;
    var signs: [8]u1 = undefined;

    inline for (0..8) |i| {
        var xb: [32]u8 = raw[i * 32 ..][0..32].*;
        signs[i] = @truncate(xb[31] >> 7);
        xb[31] &= 0x7f;
        var or_all: u8 = 0;
        for (xb) |b| or_all |= b;
        if (or_all == 0) return error.NonCanonicalPoint;
        const x = Fq.from_bytes(xb) catch return error.NonCanonicalPoint;
        xs[i] = x;
        rhs[i] = vf.fq_add(vf.fq_mul(vf.fq_sq(x), x), vesta.curve_b);
    }

    const roots = Fq.sqrt_x8(rhs);
    inline for (0..8) |i| {
        const y_root = roots[i] orelse return error.PointNotOnCurve;
        var y_limbs = y_root.to_limbs();
        const is_odd: u1 = @truncate(y_limbs[0] & 1);
        const y = if (is_odd == signs[i]) y_root else blk: {
            y_limbs = vf.fq_sub(.{ .limbs = Fq.modulus_limbs }, .{ .limbs = y_limbs }).limbs;
            break :blk vf.fq_neg(y_root);
        };
        if (@as(u1, @truncate(y_limbs[0] & 1)) != signs[i]) return error.NonCanonicalPoint;
        out_pts[i] = .{ .x = xs[i], .y = y };
        out_y_bytes[i] = write_le_u64x4(y_limbs);
    }
    assert(!out_pts[0].is_identity());
    assert(!out_pts[7].is_identity());
}

/// Decodes 4 canonical non-identity compressed Vesta points using 4-way interleaved `sqrt_x4`.
/// Writes affine points to `out_pts` and canonical uncompressed `y` bytes to `out_y_bytes`.
pub fn decode_affine_batch4(
    raw: *const [4 * 32]u8,
    out_pts: *[4]Affine,
    out_y_bytes: *[4][32]u8,
) Error!void {
    var xs: [4]Fq = undefined;
    var rhs: [4]Fq = undefined;
    var signs: [4]u1 = undefined;

    inline for (0..4) |i| {
        var xb: [32]u8 = raw[i * 32 ..][0..32].*;
        signs[i] = @truncate(xb[31] >> 7);
        xb[31] &= 0x7f;
        var or_all: u8 = 0;
        for (xb) |b| or_all |= b;
        if (or_all == 0) return error.NonCanonicalPoint;
        const x = Fq.from_bytes(xb) catch return error.NonCanonicalPoint;
        xs[i] = x;
        rhs[i] = vf.fq_add(vf.fq_mul(vf.fq_sq(x), x), vesta.curve_b);
    }

    const roots = Fq.sqrt_x4(rhs);
    inline for (0..4) |i| {
        const y_root = roots[i] orelse return error.PointNotOnCurve;
        var y_limbs = y_root.to_limbs();
        const is_odd: u1 = @truncate(y_limbs[0] & 1);
        const y = if (is_odd == signs[i]) y_root else blk: {
            y_limbs = vf.fq_sub(.{ .limbs = Fq.modulus_limbs }, .{ .limbs = y_limbs }).limbs;
            break :blk vf.fq_neg(y_root);
        };
        if (@as(u1, @truncate(y_limbs[0] & 1)) != signs[i]) return error.NonCanonicalPoint;
        out_pts[i] = .{ .x = xs[i], .y = y };
        out_y_bytes[i] = write_le_u64x4(y_limbs);
    }
    assert(!out_pts[0].is_identity());
    assert(!out_pts[3].is_identity());
}

/// Decodes a single canonical non-identity compressed Vesta point to affine + `y` bytes.
pub fn decode_affine_one(
    raw: *const [32]u8,
    out_pt: *Affine,
    out_y_bytes: *[32]u8,
) Error!void {
    var xb: [32]u8 = raw.*;
    const sign: u1 = @truncate(xb[31] >> 7);
    xb[31] &= 0x7f;
    var or_all: u8 = 0;
    for (xb) |b| or_all |= b;
    if (or_all == 0) return error.NonCanonicalPoint;
    const x = Fq.from_bytes(xb) catch return error.NonCanonicalPoint;
    const rhs = vf.fq_add(vf.fq_mul(vf.fq_sq(x), x), vesta.curve_b);
    const y_root = rhs.sqrt() orelse return error.PointNotOnCurve;
    var y_limbs = y_root.to_limbs();
    const is_odd: u1 = @truncate(y_limbs[0] & 1);
    const y = if (is_odd == sign) y_root else blk: {
        y_limbs = vf.fq_sub(.{ .limbs = Fq.modulus_limbs }, .{ .limbs = y_limbs }).limbs;
        break :blk vf.fq_neg(y_root);
    };
    if (@as(u1, @truncate(y_limbs[0] & 1)) != sign) return error.NonCanonicalPoint;
    out_pt.* = .{ .x = x, .y = y };
    out_y_bytes.* = write_le_u64x4(y_limbs);
    assert(!out_pt.is_identity());
    assert((out_y_bytes[31] & 0x80) == 0);
}

inline fn apply_chord(p: Affine, q_x: Fq, numer: Fq, inv_d: Fq) Affine {
    const lam = vf.fq_mul(numer, inv_d);
    const x3 = vf.fq_sub(vf.fq_sub(vf.fq_sq(lam), p.x), q_x);
    const y3 = vf.fq_sub(vf.fq_mul(lam, vf.fq_sub(p.x, x3)), p.y);
    return .{ .x = x3, .y = y3 };
}

fn batch_add_scratch(scratch: *MsmScratch, acc: []Affine, rhs: []const Affine) void {
    const n = acc.len;
    assert(n == rhs.len and n <= batch_cap);
    if (n == 0) return;

    const diffs = &scratch.diffs;
    const prods = &scratch.prods;
    const actions = &scratch.actions;

    var cur_prod = Fq.one;
    var has_chord = false;
    var has_special = false;
    prods[0] = Fq.one;
    for (0..n) |i| {
        const p = acc[i];
        const q = rhs[i];
        if (!p.is_identity() and !q.is_identity() and !p.x.eql(q.x)) {
            actions[i] = .add;
            const d = vf.fq_sub(q.x, p.x);
            diffs[i] = d;
            cur_prod = vf.fq_mul(cur_prod, d);
            has_chord = true;
        } else {
            has_special = true;
            if (p.is_identity()) {
                actions[i] = .copy_rhs;
            } else if (q.is_identity()) {
                actions[i] = .keep_acc;
            } else if (p.y.eql(q.y) and !p.y.is_zero()) {
                actions[i] = .double;
                const d = vf.fq_double(p.y);
                diffs[i] = d;
                cur_prod = vf.fq_mul(cur_prod, d);
                has_chord = true;
            } else {
                actions[i] = .set_identity;
            }
        }
        prods[i + 1] = cur_prod;
    }

    var inv_prod = if (has_chord) vf.fq_invert(cur_prod).? else Fq.one;
    if (!has_special) {
        var rev: usize = n;
        while (rev > 0) {
            rev -= 1;
            const p = acc[rev];
            const q = rhs[rev];
            const inv_d = vf.fq_mul(inv_prod, prods[rev]);
            inv_prod = vf.fq_mul(inv_prod, diffs[rev]);
            acc[rev] = apply_chord(p, q.x, vf.fq_sub(q.y, p.y), inv_d);
        }
        assert(!cur_prod.is_zero());
        return;
    }
    batch_add_scratch_general(scratch, acc, rhs, inv_prod);
    assert(!cur_prod.is_zero());
}

fn batch_add_scratch_general(
    scratch: *MsmScratch,
    acc: []Affine,
    rhs: []const Affine,
    inv_init: Fq,
) void {
    const diffs = &scratch.diffs;
    const prods = &scratch.prods;
    const actions = &scratch.actions;
    var inv_prod = inv_init;
    var rev: usize = acc.len;
    assert(acc.len == rhs.len and acc.len <= batch_cap);
    while (rev > 0) {
        rev -= 1;
        switch (actions[rev]) {
            .copy_rhs => acc[rev] = rhs[rev],
            .keep_acc => {},
            .set_identity => acc[rev] = Affine.identity,
            .add => {
                const p = acc[rev];
                const q = rhs[rev];
                const inv_d = vf.fq_mul(inv_prod, prods[rev]);
                inv_prod = vf.fq_mul(inv_prod, diffs[rev]);
                acc[rev] = apply_chord(p, q.x, vf.fq_sub(q.y, p.y), inv_d);
            },
            .double => {
                const p = acc[rev];
                const inv_d = vf.fq_mul(inv_prod, prods[rev]);
                inv_prod = vf.fq_mul(inv_prod, diffs[rev]);
                const x2 = vf.fq_sq(p.x);
                acc[rev] = apply_chord(p, p.x, vf.fq_add(vf.fq_double(x2), x2), inv_d);
            },
        }
    }
    assert(rev == 0);
}

inline fn stage_slot(scratch: *MsmScratch, slot: u16, pt: Affine) void {
    const idx = scratch.batch_len;
    assert(slot < max_buckets and idx < batch_cap);
    const buckets = &scratch.buckets;
    const acc_batch = &scratch.acc_batch;
    const rhs_batch = &scratch.rhs_batch;
    const slot_batch = &scratch.slot_batch;
    const used = &scratch.used;
    used[slot >> 6] |= @as(u64, 1) << @intCast(slot & 63);
    slot_batch[idx] = slot;
    acc_batch[idx] = buckets[slot];
    rhs_batch[idx] = pt;
    scratch.batch_len = idx + 1;
    assert(scratch.batch_len <= batch_cap);
}

fn flush_and_refill(scratch: *MsmScratch) void {
    const n = scratch.batch_len;
    assert(n > 0 and n <= batch_cap);
    const buckets = &scratch.buckets;
    const acc_batch = &scratch.acc_batch;
    const rhs_batch = &scratch.rhs_batch;
    const slot_batch = &scratch.slot_batch;
    const defer_pt = &scratch.defer_pt;
    const defer_slot = &scratch.defer_slot;
    const used = &scratch.used;
    batch_add_scratch(scratch, acc_batch[0..n], rhs_batch[0..n]);
    for (0..n) |k| {
        const slot = slot_batch[k];
        buckets[slot] = acc_batch[k];
        used[slot >> 6] = 0;
    }
    scratch.batch_len = 0;

    var write_idx: usize = 0;
    for (0..scratch.defer_len) |i| {
        const slot = defer_slot[i];
        const pt = defer_pt[i];
        const w_idx = slot >> 6;
        const bit: u64 = @as(u64, 1) << @intCast(slot & 63);
        if ((used[w_idx] & bit) == 0 and buckets[slot].is_identity()) {
            buckets[slot] = pt;
        } else if ((used[w_idx] & bit) == 0 and scratch.batch_len < batch_cap) {
            stage_slot(scratch, slot, pt);
        } else {
            defer_slot[write_idx] = slot;
            defer_pt[write_idx] = pt;
            write_idx += 1;
        }
    }
    scratch.defer_len = write_idx;
    assert(scratch.batch_len <= batch_cap);
}

inline fn push_bucket(scratch: *MsmScratch, slot: u16, pt: Affine) void {
    assert(slot < max_buckets);
    if (pt.is_identity()) return;
    const buckets = &scratch.buckets;
    const used = &scratch.used;
    const defer_pt = &scratch.defer_pt;
    const defer_slot = &scratch.defer_slot;
    const w_idx = slot >> 6;
    const bit: u64 = @as(u64, 1) << @intCast(slot & 63);
    if ((used[w_idx] & bit) == 0) {
        if (buckets[slot].is_identity()) {
            buckets[slot] = pt;
            return;
        }
        if (scratch.batch_len < batch_cap) {
            stage_slot(scratch, slot, pt);
            if (scratch.batch_len == batch_cap) flush_and_refill(scratch);
            return;
        }
    }
    if (scratch.defer_len == defer_cap) flush_and_refill(scratch);
    if ((used[w_idx] & bit) == 0) {
        if (buckets[slot].is_identity()) {
            buckets[slot] = pt;
            return;
        }
        if (scratch.batch_len < batch_cap) {
            stage_slot(scratch, slot, pt);
            return;
        }
    }
    assert(scratch.defer_len < defer_cap);
    defer_slot[scratch.defer_len] = slot;
    defer_pt[scratch.defer_len] = pt;
    scratch.defer_len += 1;
}

fn finish_buckets(
    scratch: *MsmScratch,
    comptime bucket_count: usize,
    top_window: bool,
) Point {
    const buckets = &scratch.buckets;
    var guard: usize = 0;
    while (scratch.batch_len > 0 or scratch.defer_len > 0) : (guard += 1) {
        assert(guard <= defer_cap + 2);
        flush_and_refill(scratch);
    }
    assert(scratch.batch_len == 0 and scratch.defer_len == 0);
    if (bucket_count == 2048) {
        if (top_window) {
            return vf.reduce_affine_buckets(128, buckets[0..128]);
        }
        return reduce_buckets_2048_batched(scratch);
    }
    return vf.reduce_affine_buckets(bucket_count, buckets[0..bucket_count]);
}

/// Chunked batch-affine reduction of 2,048 buckets (`K = 256` chunks of `L = 8`).
/// Computes `sum_{i=0}^{2047} (i + 1) * B[i] = sum_k S[k] + 8 * sum_{k=1}^{255} k * R[k]`.
fn reduce_buckets_2048_batched(scratch: *MsmScratch) Point {
    const k_chunks: usize = 256;
    const chunk_len: usize = 8;
    comptime {
        assert(k_chunks * chunk_len == 2048);
        assert(k_chunks <= batch_cap);
    }
    const buckets = &scratch.buckets;
    const defer_pt = &scratch.defer_pt;
    const rhs_batch = &scratch.rhs_batch;
    // Reuse scratch.defer_pt[0..512] for `run` and `sum` (zero stack usage!).
    const run = defer_pt[0..k_chunks];
    const sum = defer_pt[k_chunks .. 2 * k_chunks];
    for (0..k_chunks) |k| {
        const top = buckets[k * chunk_len + (chunk_len - 1)];
        run[k] = top;
        sum[k] = top;
    }
    var j: usize = chunk_len - 1;
    while (j > 0) {
        j -= 1;
        for (0..k_chunks) |k| rhs_batch[k] = buckets[k * chunk_len + j];
        batch_add_scratch(scratch, run, rhs_batch[0..k_chunks]);
        batch_add_scratch(scratch, sum, run);
    }
    // Fold `sum[0..256]` via 128 + 64 affine adds, then Jacobian sum of 64 points.
    batch_add_scratch(scratch, sum[0..128], sum[128..256]);
    batch_add_scratch(scratch, sum[0..64], sum[64..128]);
    var total = vf.reduce_affine_buckets(k_chunks - 1, run[1..k_chunks]);
    if (!total.z.is_zero()) {
        total = vf.jac_double_pub(vf.jac_double_pub(vf.jac_double_pub(total)));
    }
    for (0..64) |k| {
        if (!sum[k].is_identity()) total = vf.jac_madd_pub(total, sum[k]);
    }
    assert(total.z.is_zero() or !total.x.is_zero());
    return total;
}

fn prepare_glv(
    scratch: *MsmScratch,
    points: []const Affine,
    scalars: []const Fp,
) usize {
    const n = points.len;
    assert(n == scalars.len and n <= max_dyn_terms);
    const glv_lo = &scratch.glv_lo;
    const glv_hi = &scratch.glv_hi;
    const phi_x = &scratch.phi_x;
    const glv_flags = &scratch.glv_flags;
    var active_count: usize = 0;
    for (0..n) |i| {
        if (points[i].is_identity() or scalars[i].is_zero()) {
            glv_flags[i] = 0;
            continue;
        }
        const sp = glv.split(vf.fp_to_limbs(scalars[i]));
        glv_lo[i] = sp.lo;
        glv_hi[i] = sp.hi;
        phi_x[i] = vf.fq_mul(points[i].x, glv.beta_q);
        glv_flags[i] = 4 | @as(u8, @intFromBool(sp.lo_neg)) |
            (@as(u8, @intFromBool(sp.hi_neg)) << 1);
        active_count += 1;
    }
    assert(active_count <= n);
    return active_count;
}

fn msm_glv_batched(
    comptime window_bits: u32,
    scratch: *MsmScratch,
    points: []const Affine,
) Point {
    const window_count: u32 = (127 + window_bits) / window_bits;
    const bucket_count: usize = @as(usize, 1) << @intCast(window_bits - 1);
    const words: usize = (bucket_count + 63) / 64;
    const n = points.len;
    comptime assert(bucket_count <= max_buckets);
    assert(n > 0 and n <= max_dyn_terms);

    const glv_lo = &scratch.glv_lo;
    const glv_hi = &scratch.glv_hi;
    const phi_x = &scratch.phi_x;
    const glv_flags = &scratch.glv_flags;
    const buckets = &scratch.buckets;
    const used = &scratch.used;

    var acc = Point.identity;
    var win: u32 = window_count;
    while (win > 0) {
        win -= 1;
        @memset(buckets[0..bucket_count], Affine.identity);
        @memset(used[0..words], 0);
        scratch.batch_len = 0;
        scratch.defer_len = 0;

        for (0..n) |i| {
            const flags = glv_flags[i];
            if (flags == 0) continue;
            const p = points[i];
            const d_lo = glv.signed_window_127(window_bits, glv_lo[i], win);
            if (d_lo != 0) {
                const neg = (d_lo < 0) != ((flags & 1) != 0);
                const slot: u16 = @intCast((if (d_lo > 0) d_lo else -d_lo) - 1);
                push_bucket(scratch, slot, if (neg) p.neg() else p);
            }
            const d_hi = glv.signed_window_127(window_bits, glv_hi[i], win);
            if (d_hi != 0) {
                const neg = (d_hi < 0) != ((flags & 2) != 0);
                const slot: u16 = @intCast((if (d_hi > 0) d_hi else -d_hi) - 1);
                const phi_p = Affine{
                    .x = phi_x[i],
                    .y = if (neg) vf.fq_neg(p.y) else p.y,
                };
                push_bucket(scratch, slot, phi_p);
            }
        }
        if (!acc.z.is_zero()) {
            for (0..window_bits) |_| acc = vf.jac_double_pub(acc);
        }
        acc = vf.jac_add_pub(acc, finish_buckets(scratch, bucket_count, win == window_count - 1));
    }
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

fn msm_glv_jacobian(
    comptime window_bits: u32,
    scratch: *MsmScratch,
    points: []const Affine,
) Point {
    const window_count: u32 = (127 + window_bits) / window_bits;
    const bucket_count: usize = @as(usize, 1) << @intCast(window_bits - 1);
    const n = points.len;
    assert(n > 0 and n <= max_dyn_terms);

    const glv_lo = &scratch.glv_lo;
    const glv_hi = &scratch.glv_hi;
    const phi_x = &scratch.phi_x;
    const glv_flags = &scratch.glv_flags;

    var buckets: [bucket_count]Point = undefined;
    var acc = Point.identity;
    var win: u32 = window_count;
    while (win > 0) {
        win -= 1;
        @memset(&buckets, Point.identity);
        for (0..n) |i| {
            const flags = glv_flags[i];
            if (flags == 0) continue;
            const p = points[i];
            const d_lo = glv.signed_window_127(window_bits, glv_lo[i], win);
            if (d_lo != 0) {
                const neg = (d_lo < 0) != ((flags & 1) != 0);
                const slot: usize = @intCast((if (d_lo > 0) d_lo else -d_lo) - 1);
                buckets[slot] = vf.jac_madd_pub(buckets[slot], if (neg) p.neg() else p);
            }
            const d_hi = glv.signed_window_127(window_bits, glv_hi[i], win);
            if (d_hi != 0) {
                const neg = (d_hi < 0) != ((flags & 2) != 0);
                const slot: usize = @intCast((if (d_hi > 0) d_hi else -d_hi) - 1);
                const phi_p = Affine{
                    .x = phi_x[i],
                    .y = if (neg) vf.fq_neg(p.y) else p.y,
                };
                buckets[slot] = vf.jac_madd_pub(buckets[slot], phi_p);
            }
        }
        var running = Point.identity;
        var win_sum = Point.identity;
        var idx: usize = bucket_count;
        while (idx > 0) {
            idx -= 1;
            if (!buckets[idx].z.is_zero()) running = vf.jac_add_pub(running, buckets[idx]);
            if (!running.z.is_zero()) win_sum = vf.jac_add_pub(win_sum, running);
        }
        if (!acc.z.is_zero()) {
            for (0..window_bits) |_| acc = vf.jac_double_pub(acc);
        }
        acc = vf.jac_add_pub(acc, win_sum);
    }
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

/// Evaluates `sum_i scalars[i] * points[i]` for affine Vesta points using GLV + scratch memory.
pub fn msm_affine(
    scratch: *MsmScratch,
    points: []const Affine,
    scalars: []const Fp,
) Error!Point {
    if (points.len != scalars.len) return error.LengthMismatch;
    if (points.len > max_dyn_terms) return error.TooManyTerms;
    const active = prepare_glv(scratch, points, scalars);
    assert(active <= points.len);
    if (active == 0) return Point.identity;
    if (active <= 48) return msm_glv_jacobian(6, scratch, points);
    if (active <= 256) return msm_glv_jacobian(7, scratch, points);
    if (active <= 1024) return msm_glv_batched(10, scratch, points);
    if (active <= 4096) return msm_glv_batched(11, scratch, points);
    return msm_glv_batched(12, scratch, points);
}
