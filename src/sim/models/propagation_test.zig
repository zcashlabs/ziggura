//! Tests for `src/sim/models/propagation.zig` covering deterministic seeded sweeps, rare 64-width
//! and 2 MB
//! bodies, all simulated bug-classifier faults with single-seed replay, dishonest-proposer
//! codeword rejections, invalid bounds, and real Mainnet transactions from `fixtures/nu7.zref`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const bm = @import("propagation.zig");
const body_mod = @import("../../wire/root.zig").propagation.body;
const profile = @import("../../wire/root.zig").propagation.profile;
const rs = @import("../../wire/root.zig").propagation.rs;
const tree = @import("../../wire/root.zig").propagation.tree;
const block = @import("../../consensus/root.zig").block;
const codec = @import("../../common/root.zig").codec;
const digest = @import("../../chain/root.zig").digest;
const reference = @import("../../audit/root.zig").reference;
const tx = @import("../../chain/root.zig").transaction;

const DishonestFixture = struct {
    coding: profile.Coding,
    root: [32]u8,
    math: rs.Workspace,
    merkle: tree.Tree,
    shards: [body_mod.max_encoded_bytes]u8,
    proof: body_mod.Proof,

    fn build(
        self: *DishonestFixture,
        raw: []const u8,
        tx_count: u32,
        corrupt_parity: bool,
        nonzero_tail: bool,
    ) !void {
        assert(raw.len >= 1 and raw.len <= bm.max_body_bytes);
        assert(corrupt_parity or nonzero_tail);
        self.math.init();
        const coding = try profile.derive(raw.len, tx_count);
        try coding.validate();
        const s: usize = coding.part_bytes;
        const src_end: usize = @as(usize, coding.k) * s;
        const total_end: usize = @as(usize, coding.n) * s;
        const shards = &self.shards;
        @memcpy(shards[0..raw.len], raw);
        @memset(shards[raw.len..src_end], 0);
        if (nonzero_tail) {
            assert(src_end > raw.len);
            shards[raw.len] = 0x42;
        }
        try self.math.encode(
            coding.k,
            coding.n,
            coding.part_bytes,
            shards[0..src_end],
            shards[src_end..total_end],
        );
        if (corrupt_parity) {
            shards[src_end] ^= 0xFF;
        }
        try self.merkle.init(coding, shards[0..total_end]);
        self.coding = coding;
        self.root = self.merkle.root();
    }

    fn wire_part(self: *DishonestFixture, index: u32) !body_mod.Part {
        assert(index < self.coding.n);
        const len = self.coding.wire_len(index).?;
        assert(len > 0 and len <= self.coding.part_bytes);
        const off = @as(usize, index) * @as(usize, self.coding.part_bytes);
        const shards = &self.shards;
        const sibs = try self.merkle.proof(index, &self.proof);
        return .{ .payload = shards[off .. off + len], .siblings = sibs };
    }
};

fn extract_non_coinbase_body(raw_block: []const u8) !struct { body: []const u8, tx_count: u32 } {
    assert(raw_block.len > 140);
    const parsed = try block.Parsed.parse(raw_block, .mainnet);
    assert(parsed.count >= 1);
    var r = try codec.Reader.init(parsed.transactions);
    _ = try tx.Tx.read(&r);
    return .{ .body = parsed.transactions[r.pos..], .tx_count = parsed.count };
}

fn verify_restored_txs(expected: []const u8, restored: []const u8, non_cb: u32) !void {
    assert(expected.len == restored.len);
    assert(non_cb >= 1);
    try testing.expectEqualSlices(u8, expected, restored);
    var r_exp = try codec.Reader.init(expected);
    var r_got = try codec.Reader.init(restored);
    for (0..non_cb) |_| {
        const t_exp = try tx.Tx.read(&r_exp);
        const t_got = try tx.Tx.read(&r_got);
        const id_exp = digest.ids(&t_exp);
        const id_got = digest.ids(&t_got);
        try testing.expectEqual(id_exp.txid, id_got.txid);
        try testing.expectEqual(id_exp.auth, id_got.auth);
    }
    try testing.expectEqual(@as(usize, 0), r_exp.left());
    try testing.expectEqual(@as(usize, 0), r_got.left());
}

test "bp_model: seeded property run covers loss, reorder, duplicates, corruptions, and resets" {
    var fail = bm.Failure{};
    var tel = bm.Telemetry{};
    const seed: u64 = 0xB971_0001;
    const cases: u32 = 128;

    const r1 = try bm.run_detailed(testing.allocator, seed, cases, &fail, .none, &tel);
    try testing.expectEqual(seed, r1.seed);
    try testing.expectEqual(cases, r1.cases);
    try testing.expect(r1.steps >= cases);
    try testing.expectEqual(bm.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);

    try testing.expect(tel.empty_cases >= 1);
    try testing.expect(tel.small_cases >= 80);
    try testing.expect(tel.medium_cases >= 1);
    try testing.expect(tel.parity_reconstructions >= 20);
    try testing.expect(tel.systematic_completions >= 10);
    try testing.expect(tel.duplicates_checked >= 20);
    try testing.expect(tel.corruptions_rejected >= 100);
    try testing.expect(tel.resets_replayed >= 10);
    try testing.expect(tel.parts_verified >= 200);

    // Determinism across repeated runs and stable Debug/ReleaseSafe digest pin.
    var fail2 = bm.Failure{};
    const r2 = try bm.run(testing.allocator, seed, cases, &fail2);
    try testing.expectEqualDeep(r1, r2);

    var fail3 = bm.Failure{};
    const r3 = try bm.run(testing.allocator, 42, 16, &fail3);
    try testing.expectEqual(@as(u64, 95), r3.steps);
    try testing.expectEqualSlices(
        u8,
        "307753460256619df3704771af2134a4005b55144edd4cdc33442b064c08ab4b",
        &std.fmt.bytesToHex(r3.digest, .lower),
    );
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "bp_model: explicit empty, boundary, 64-width, and full 2,000,000-byte bodies" {
    const runner = try testing.allocator.create(bm.Runner);
    defer testing.allocator.destroy(runner);
    runner.init(.none);
    const receiver = &runner.receiver;

    // Empty coinbase-only body.
    const empty_out = bm.eval_explicit_body(runner, 1, &.{}, 1, .mixed_exact_k, false);
    try testing.expectEqual(bm.FailureClass.none, empty_out.class);
    try testing.expectEqual(@as(usize, 0), receiver.raw().?.len);

    // Boundary small sizes (1, 4096, 4097), 64-width at S=4096 (262_144), and full 2 MB block.
    const buf = try testing.allocator.alloc(u8, bm.max_body_bytes);
    defer testing.allocator.free(buf);
    for (buf, 0..) |*b, i| b.* = @truncate((i * 131 + 17) ^ (i >> 7));

    const shapes = [_]struct { len: usize, tx_count: u32, mode: bm.DeliveryMode, reset: bool }{
        .{ .len = 1, .tx_count = 2, .mode = .parity_heavy, .reset = false },
        .{ .len = 4_096, .tx_count = 3, .mode = .tail_dropped, .reset = false },
        .{ .len = 4_097, .tx_count = 4, .mode = .parity_heavy, .reset = true },
        .{ .len = 64 * 4_096 - 13, .tx_count = 80, .mode = .parity_heavy, .reset = true },
        .{ .len = 64 * 4_096, .tx_count = 90, .mode = .systematic_only, .reset = false },
        .{ .len = bm.max_body_bytes, .tx_count = 500, .mode = .parity_heavy, .reset = true },
        .{ .len = bm.max_body_bytes, .tx_count = 500, .mode = .tail_dropped, .reset = false },
    };

    for (shapes, 0..) |s, idx| {
        const out = bm.eval_explicit_body(
            runner,
            0x9000 + @as(u64, idx),
            buf[0..s.len],
            s.tx_count,
            s.mode,
            s.reset,
        );
        try testing.expectEqual(bm.FailureClass.none, out.class);
        try testing.expectEqualSlices(u8, buf[0..s.len], receiver.raw().?);
    }
    try testing.expectEqual(@as(u32, 64), receiver.coding.k);
    try testing.expectEqual(@as(u32, 86), receiver.coding.n);
    try testing.expectEqual(@as(u32, 31_296), receiver.coding.part_bytes);
}

test "bp_model: simulated bug classifier fires exact FailureClass and replays on one seed" {
    const cases = [_]struct { fault: bm.Fault, class: bm.FailureClass }{
        .{ .fault = .premature_complete, .class = .premature_complete },
        .{ .fault = .corrupt_accept, .class = .corruption_accepted },
        .{ .fault = .count_drift_on_corrupt, .class = .corruption_mutated_count },
        .{ .fault = .duplicate_as_accepted, .class = .duplicate_wrong_outcome },
        .{ .fault = .raw_byte_mismatch, .class = .raw_mismatch },
        .{ .fault = .regenerated_part_mismatch, .class = .codeword_mismatch },
        .{ .fault = .reset_leak, .class = .reset_state_leak },
    };

    for (cases) |tc| {
        var fail = bm.Failure{};
        const err = bm.run_with_fault(testing.allocator, 0x100, 64, &fail, tc.fault);
        try testing.expectError(error.PropertyFailed, err);
        try testing.expectEqual(tc.class, fail.class);
        try testing.expect(fail.steps >= 1);
        try testing.expect(std.mem.indexOf(u8, fail.text(), @tagName(tc.class)) != null);

        // Exact single-seed replay must reproduce identical failure class, steps, and detail.
        var replay = bm.Failure{};
        const err2 = bm.run_with_fault(testing.allocator, fail.seed, 1, &replay, tc.fault);
        try testing.expectError(error.PropertyFailed, err2);
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.class, replay.class);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}

test "bp_model: dishonest proposer codewords and invalid bounds fail closed" {
    var fail = bm.Failure{};
    try testing.expectError(error.InvalidCaseCount, bm.run(testing.allocator, 1, 0, &fail));
    try testing.expectError(
        error.InvalidCaseCount,
        bm.run(testing.allocator, 1, bm.max_cases + 1, &fail),
    );
    try testing.expectEqual(bm.FailureClass.none, fail.class);

    const fix = try testing.allocator.create(DishonestFixture);
    defer testing.allocator.destroy(fix);
    const recv = try testing.allocator.create(body_mod.Body);
    defer testing.allocator.destroy(recv);
    recv.init();

    var payload: [10_000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 29 + 3);

    // 1. Corrupted parity in committed root + parity needed (k=3, n=4: deliver 0, 1, 3).
    try fix.build(&payload, 5, true, false);
    try recv.begin(fix.coding, fix.root);
    const p0 = try fix.wire_part(0);
    try testing.expectEqual(body_mod.Outcome.accepted, try recv.accept(0, p0.payload, p0.siblings));
    const p1 = try fix.wire_part(1);
    try testing.expectEqual(body_mod.Outcome.accepted, try recv.accept(1, p1.payload, p1.siblings));
    const p3 = try fix.wire_part(3);
    try testing.expectError(error.CodewordMismatch, recv.accept(3, p3.payload, p3.siblings));
    try testing.expect(recv.raw() == null);
    try testing.expectEqual(body_mod.State.failed, recv.state);

    // 2. Same dishonest parity root, but all k=3 systematic parts arrive -> intact `.systematic`.
    try recv.begin(fix.coding, fix.root);
    for (0..3) |idx| {
        const part = try fix.wire_part(@intCast(idx));
        const expected: body_mod.Outcome = if (idx < 2) .accepted else .complete;
        const got = try recv.accept(@intCast(idx), part.payload, part.siblings);
        try testing.expectEqual(expected, got);
    }
    try testing.expectEqual(body_mod.State.systematic, recv.state);
    try testing.expectEqualSlices(u8, &payload, recv.raw().?);
    var out_proof: body_mod.Proof = undefined;
    _ = try recv.part(0, &out_proof);
    try testing.expectError(error.PartUnavailable, recv.part(3, &out_proof));

    // 3. Non-zero padding tail committed in root + RS restore -> fails closed with NonZeroTail.
    try fix.build(&payload, 5, false, true);
    try recv.begin(fix.coding, fix.root);
    const q0 = try fix.wire_part(0);
    try testing.expectEqual(body_mod.Outcome.accepted, try recv.accept(0, q0.payload, q0.siblings));
    const q1 = try fix.wire_part(1);
    try testing.expectEqual(body_mod.Outcome.accepted, try recv.accept(1, q1.payload, q1.siblings));
    const q3 = try fix.wire_part(3);
    try testing.expectError(error.NonZeroTail, recv.accept(3, q3.payload, q3.siblings));
    try testing.expect(recv.raw() == null);
    try testing.expectEqual(body_mod.State.failed, recv.state);
}

test "bp_model: real Mainnet fixtures/nu7.zref blocks through bp_body under delivery faults" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const runner = try testing.allocator.create(bm.Runner);
    defer testing.allocator.destroy(runner);
    runner.init(.none);
    const receiver = &runner.receiver;

    var ref = try reference.Reader.init(data);
    var checked_nonempty: u32 = 0;
    var checked_empty: u32 = 0;
    var checked_txs: u32 = 0;
    var max_k_seen: u32 = 0;

    for (0..reference.count) |b_idx| {
        const rec = try ref.next();
        const ext = try extract_non_coinbase_body(rec.bytes);
        if (ext.tx_count == 1) {
            if (checked_empty < 8) {
                const out = bm.eval_explicit_body(
                    runner,
                    rec.height,
                    &.{},
                    1,
                    .mixed_exact_k,
                    false,
                );
                try testing.expectEqual(bm.FailureClass.none, out.class);
                try testing.expectEqual(@as(usize, 0), receiver.raw().?.len);
                checked_empty += 1;
            }
            continue;
        }
        const coding = try profile.derive(ext.body.len, ext.tx_count);
        const take = checked_nonempty < 24 or coding.k > max_k_seen;
        if (!take) continue;
        max_k_seen = @max(max_k_seen, coding.k);

        const mode: bm.DeliveryMode = @enumFromInt(@as(u8, @intCast(b_idx % 5)));
        const do_reset = (checked_nonempty % 3) == 0;
        const out = bm.eval_explicit_body(
            runner,
            rec.height,
            ext.body,
            ext.tx_count,
            mode,
            do_reset,
        );
        try testing.expectEqual(bm.FailureClass.none, out.class);
        try verify_restored_txs(ext.body, receiver.raw().?, ext.tx_count - 1);
        checked_nonempty += 1;
        checked_txs += ext.tx_count - 1;
    }

    try testing.expect(checked_empty >= 4);
    try testing.expect(checked_nonempty >= 24);
    try testing.expect(checked_txs >= 100);
    try testing.expect(max_k_seen >= 10);
}
