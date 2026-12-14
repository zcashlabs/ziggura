//! Bounded, deterministic, failure-class-preserving counterexample shrinker.
//!
//! Design and provenance:
//! - Two-phase minimization inspired by delta debugging (Zeller & Hildebrandt 2002,
//!   binary chunk range removal) followed by per-operation argument simplification
//!   and a final cleanup pass (QuickCheck / Hypothesis shrink-toward-zero ordering).
//! - Original clean-room Zig implementation for `zakura-zig`. Zero heap allocation,
//!   zero recursion, zero wall-clock reads, strictly bounded evaluation budget.
//! - A shrink candidate is accepted ONLY when re-evaluation reproduces the EXACT same
//!   `FailureClass` as the original counterexample (never sliding across failure classes).

const std = @import("std");
const assert = std.debug.assert;

pub const default_max_evals: u32 = 256;
pub const max_passes: u32 = 4;

/// Property suite selected deterministically from each case's `u64` seed.
pub const Suite = enum(u8) {
    index = 0,
    tx_codec = 1,
    regtest_node = 2,
};

/// Distinct failure classes preserved across shrinking (never merged).
pub const FailureClass = enum(u8) {
    none = 0,
    index_lookup_mismatch,
    index_live_mismatch,
    index_used_mismatch,
    index_overlay_leak,
    index_stamp_mismatch,
    index_error_mismatch,
    index_tag_collision,
    tx_decode_mismatch,
    tx_field_mismatch,
    tx_reader_cursor,
    tx_stream_mismatch,
    tx_digest_mismatch,
    tx_mutation_accepted,
    node_tip_mismatch,
    node_height_mismatch,
    node_balance_mismatch,
    node_index_mismatch,
    node_block_mismatch,
    node_generation_mismatch,
    node_error_mismatch,
    node_branch_isolation,
    node_disk_mismatch,
    injected_bug_a,
    injected_bug_b,
};

/// Summary returned by `shrink`.
pub const ShrinkResult = struct {
    original_steps: u32,
    minimized_steps: u32,
    evals: u32,
    class: FailureClass,
};

/// Deterministically minimizes `program` in-place while preserving `target_class`.
///
/// `Program` must expose:
///   - `ops: [N]Op` and `len: u32`
///   - `remove_range(self: *const Program, start: u32, count: u32) Program`
///   - `simplify_op(self: *const Program, index: u32, step: u32) ?Program`
/// `Ctx` must expose:
///   - `eval(self: *Ctx, program: *const Program) FailureClass`
pub fn shrink(
    comptime Program: type,
    comptime Ctx: type,
    ctx: *Ctx,
    program: *Program,
    target_class: FailureClass,
    max_evals: u32,
) ShrinkResult {
    assert(target_class != .none);
    assert(program.len > 0 and max_evals > 0);
    const original_steps = program.len;
    var evals: u32 = 0;

    // Phase 1: Binary chunk range removal (ddmin-style), largest chunks first.
    remove_chunks(Program, Ctx, ctx, program, target_class, max_evals, &evals);

    // Phase 2: Per-operation argument simplification toward canonical minimal values.
    simplify_args(Program, Ctx, ctx, program, target_class, max_evals, &evals);

    // Phase 3: Final single-op removal pass in case simplified args made setup ops redundant.
    remove_single_pass(Program, Ctx, ctx, program, target_class, max_evals, &evals);

    // Stable replay verification of the final minimal counterexample.
    const verified = ctx.eval(program);
    assert(verified == target_class);
    assert(program.len >= 1 and program.len <= original_steps);
    return .{
        .original_steps = original_steps,
        .minimized_steps = program.len,
        .evals = evals,
        .class = verified,
    };
}

fn remove_chunks(
    comptime Program: type,
    comptime Ctx: type,
    ctx: *Ctx,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none);
    assert(best.len > 0);
    var pass: u32 = 0;
    while (pass < max_passes and evals.* < max_evals and best.len > 1) : (pass += 1) {
        var improved = false;
        var chunk: u32 = best.len / 2;
        if (chunk == 0) chunk = 1;
        var halvings: u32 = 0;
        while (chunk >= 1 and halvings < 12 and evals.* < max_evals) : (halvings += 1) {
            var pos: u32 = 0;
            while (pos < best.len and best.len > 1 and evals.* < max_evals) {
                const count: u32 = @min(chunk, best.len - pos);
                if (count >= best.len) {
                    pos += count;
                    continue;
                }
                const cand = best.remove_range(pos, count);
                evals.* += 1;
                if (ctx.eval(&cand) == target) {
                    best.* = cand;
                    improved = true;
                } else {
                    pos += count;
                }
            }
            if (chunk == 1) break;
            chunk /= 2;
        }
        if (!improved) break;
    }
}

fn simplify_args(
    comptime Program: type,
    comptime Ctx: type,
    ctx: *Ctx,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none);
    assert(best.len > 0);
    var idx: u32 = 0;
    while (idx < best.len and evals.* < max_evals) : (idx += 1) {
        var step: u32 = 0;
        var tries: u32 = 0;
        while (step < 16 and tries < 24 and evals.* < max_evals) : (tries += 1) {
            const cand = best.simplify_op(idx, step) orelse {
                step += 1;
                continue;
            };
            evals.* += 1;
            if (ctx.eval(&cand) == target) {
                best.* = cand;
            } else {
                step += 1;
            }
        }
    }
}

fn remove_single_pass(
    comptime Program: type,
    comptime Ctx: type,
    ctx: *Ctx,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none);
    assert(best.len > 0);
    var pos: u32 = 0;
    while (pos < best.len and best.len > 1 and evals.* < max_evals) {
        const cand = best.remove_range(pos, 1);
        evals.* += 1;
        if (ctx.eval(&cand) == target) {
            best.* = cand;
        } else {
            pos += 1;
        }
    }
}

// -----------------------------------------------------------------------------
// Unit Tests: Range Removal, Argument Simplification, & Class Preservation
// -----------------------------------------------------------------------------

const ToyOp = struct {
    kind: u8,
    arg: u32,
};

const ToyProgram = struct {
    ops: [32]ToyOp = undefined,
    len: u32 = 0,

    fn remove_range(self: *const ToyProgram, start: u32, count: u32) ToyProgram {
        assert(start + count <= self.len);
        assert(count > 0);
        var out = ToyProgram{ .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        return out;
    }

    fn simplify_op(self: *const ToyProgram, index: u32, step: u32) ?ToyProgram {
        assert(index < self.len);
        const cur = self.ops[index].arg;
        assert(step < 16);
        const next: u32 = switch (step) {
            0 => 0,
            1 => cur / 2,
            2 => if (cur > 0) cur - 1 else return null,
            else => return null,
        };
        if (next >= cur) return null;
        var out = self.*;
        out.ops[index].arg = next;
        return out;
    }
};

const ToyCtx = struct {
    fn eval(_: *ToyCtx, p: *const ToyProgram) FailureClass {
        assert(p.len <= p.ops.len);
        var saw_setup = false;
        var saw_trigger = false;
        var i: u32 = 0;
        while (i < p.len) : (i += 1) {
            const op = p.ops[i];
            if (op.kind == 1) saw_setup = true;
            if (op.kind == 2 and op.arg >= 5) {
                // Without setup (kind 1), fails with DIFFERENT class B!
                if (!saw_setup) return .injected_bug_b;
                saw_trigger = true;
            }
        }
        assert(i == p.len);
        return if (saw_trigger) .injected_bug_a else .none;
    }
};

test "shrinker removes irrelevant ranges, simplifies args, and preserves exact failure class" {
    var prog = ToyProgram{ .len = 20 };
    var i: u32 = 0;
    while (i < 20) : (i += 1) prog.ops[i] = .{ .kind = 0, .arg = 99 };
    prog.ops[3] = .{ .kind = 1, .arg = 42 };
    prog.ops[15] = .{ .kind = 2, .arg = 77 };

    var ctx = ToyCtx{};
    try std.testing.expectEqual(FailureClass.injected_bug_a, ctx.eval(&prog));

    var copy = prog;
    const r1 = shrink(ToyProgram, ToyCtx, &ctx, &prog, .injected_bug_a, default_max_evals);
    const r2 = shrink(ToyProgram, ToyCtx, &ctx, &copy, .injected_bug_a, default_max_evals);

    // Deterministic replay: identical results & minimal ops.
    try std.testing.expectEqualDeep(r1, r2);
    try std.testing.expectEqual(@as(u32, 20), r1.original_steps);
    try std.testing.expectEqual(@as(u32, 2), r1.minimized_steps);
    try std.testing.expectEqual(FailureClass.injected_bug_a, r1.class);
    // Setup op MUST be preserved (removing it would slide to injected_bug_b!).
    try std.testing.expectEqual(@as(u8, 1), prog.ops[0].kind);
    try std.testing.expectEqual(@as(u32, 0), prog.ops[0].arg);
    // Trigger op converges all the way down to the exact minimal threshold 5!
    try std.testing.expectEqual(@as(u8, 2), prog.ops[1].kind);
    try std.testing.expectEqual(@as(u32, 5), prog.ops[1].arg);
}
