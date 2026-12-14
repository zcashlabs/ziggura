//! Deterministic crash-consistency, fault-injection, malformed-intent, and real-NU7 tests
//! for `journal.Journal(Store).append_group` and `RecordKind.extension` (`ZIGAPPD1`).
//!
//! Provenance & licensing:
//!   - Original clean-room Zig test suite for `zakura-zig`.
//!   - Reuses `src/storage/journal.zig` v1 on-disk framing, `src/consensus/block.zig` /
//!     `src/chain/transaction.zig`,
//!     and runtime `fixtures/nu7.zref` via `src/audit/reference.zig` in tests only.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../common/root.zig").codec;
const block_mod = @import("../consensus/root.zig").block;
const tx_mod = @import("../chain/root.zig").transaction;
const reference = @import("../testing/root.zig").reference;
const j = @import("journal.zig");

const FaultStore = j.FaultStore;
const FaultJournal = j.FaultJournal;
const Hash = j.Hash;
const Replacement = j.Replacement;

const p_super: [16]u8 = "ZakuraJrnSup0001".*;
const p_hdr: [16]u8 = "ZakuraJrnHdr0001".*;
const p_body: [16]u8 = "ZakuraJrnBdy0001".*;
const p_seal: [16]u8 = "ZakuraJrnSel0001".*;

const group_blocks = [_]Replacement{
    .{ .hash = @splat(0x11), .body = "ext-one" },
    .{ .hash = @splat(0x12), .body = "ext-two" },
    .{ .hash = @splat(0x13), .body = "ext-three" },
};

fn init_base_journal(disk: *FaultStore, count: u32) j.Error!FaultJournal {
    assert(count >= 1 and count <= 4);
    var log = try FaultJournal.init(disk, .{ .network = .regtest, .journal_id = @splat(0x55) });
    var parent: Hash = j.zero_hash;
    for (0..count) |i| {
        const h: u32 = @intCast(i);
        const hash: Hash = @splat(@intCast(1 + i));
        _ = try log.append(h, hash, parent, "base");
        parent = hash;
    }
    assert(log.tip().height == count - 1);
    return log;
}

/// Recomputes body, header, and seal digests for an already sector-aligned record on `disk`.
fn resign_record(disk: *FaultStore, offset: u64) Hash {
    assert(offset >= j.records_start_offset and offset % j.sector_bytes == 0);
    const off: usize = @intCast(offset);
    const body_len = std.mem.readInt(u32, disk.durable[off + 68 ..][0..4], .little);
    assert(body_len <= j.max_body_bytes);
    const body = disk.durable[off + j.record_header_bytes ..][0..body_len];
    const body_dg = c.digest(&p_body, .{body});
    @memcpy(disk.durable[off + 168 ..][0..32], &body_dg);
    const hdr_dg = c.digest(&p_hdr, .{disk.durable[off..][0..224]});
    @memcpy(disk.durable[off + 224 ..][0..32], &hdr_dg);

    const total = j.record_total_bytes(body_len);
    const seal_off = off + total - j.record_seal_bytes;
    std.mem.writeInt(u32, disk.durable[seal_off + 24 ..][0..4], total, .little);
    const seal_dg = c.digest(&p_seal, .{ disk.durable[seal_off..][0..32], &hdr_dg, &body_dg });
    @memcpy(disk.durable[seal_off + 32 ..][0..32], &seal_dg);
    @memcpy(disk.staged[off..][0..total], disk.durable[off..][0..total]);
    return seal_dg;
}

fn resign_superblock(disk: *FaultStore, gen: u64) void {
    assert(gen >= 1);
    const slot_off: usize = @intCast(((gen - 1) & 1) * j.superblock_slot_bytes);
    const dg = c.digest(&p_super, .{disk.durable[slot_off..][0..480]});
    @memcpy(disk.durable[slot_off + 480 ..][0..32], &dg);
    @memcpy(
        disk.staged[slot_off..][0..j.superblock_bytes],
        disk.durable[slot_off..][0..j.superblock_bytes],
    );
    assert(std.mem.eql(u8, disk.durable[slot_off + 480 ..][0..32], &dg));
}

fn expect_open_err(disk: *FaultStore, want: j.Error) !void {
    assert(disk.staged.len == disk.durable.len);
    assert(disk.durable_size <= disk.durable.len);
    try testing.expectError(want, FaultJournal.open(disk, .{ .network = .regtest }));
}

fn overwrite_magic_and_resign(
    disk: *FaultStore,
    intent_off: u64,
    gen: u64,
    magic: *const [8]u8,
) void {
    assert(gen >= 1);
    assert(intent_off >= j.records_start_offset);
    const blk_off = intent_off + j.sector_bytes;
    @memcpy(disk.durable[@intCast(intent_off + j.record_header_bytes)..][0..8], magic);
    const s1 = resign_record(disk, intent_off);
    @memcpy(disk.durable[@intCast(blk_off + 136)..][0..32], &s1);
    const s2 = resign_record(disk, blk_off);
    const slot: usize = @intCast(((gen - 1) & 1) * j.superblock_slot_bytes);
    @memcpy(disk.durable[slot + 112 ..][0..32], &s2);
    resign_superblock(disk, gen);
}

fn stage_unsynced_single(disk: *FaultStore, single: []const Replacement) !u64 {
    assert(single.len == 1);
    var tail_log = try init_base_journal(disk, 2);
    const base_tail = tail_log.committed_tail();
    disk.fail_sync_countdown = 2; // Intent + block durable, superblock NOT synced.
    try testing.expectError(error.IoError, tail_log.append_group(single));
    try testing.expectError(error.Poisoned, tail_log.append_group(single));
    disk.crash_drop_unflushed();
    disk.clear_faults();
    assert(disk.durable_size > base_tail);
    return base_tail;
}

test "append_group: genesis extension, replacement_offsets, metadata, move-ahead, and reorg" {
    var staged: [32 * 1024]u8 = undefined;
    var stable: [32 * 1024]u8 = undefined;
    var disk = FaultStore.init(&staged, &stable);

    // Requires existing genesis (non-poisoning error on empty journal).
    var log = try FaultJournal.init(&disk, .{ .network = .regtest, .journal_id = @splat(0x41) });
    try testing.expectError(error.EmptyJournal, log.append_group(&group_blocks));
    try testing.expect(!log.is_poisoned());

    // Append genesis (height 0), derive offsets via unchanged replacement_offsets, extend 1..3.
    const g_meta = try log.append(0, @splat(1), j.zero_hash, "genesis");
    const ext_offset = log.committed_tail();
    const gen_before = log.generation();
    var out_offsets: [j.replacement_max]u64 = undefined;
    const expected_offsets = try log.replacement_offsets(&group_blocks, &out_offsets);
    try testing.expectEqual(@as(usize, 3), expected_offsets.len);

    try log.append_group(&group_blocks);
    try testing.expectEqual(gen_before + 1, log.generation());
    try testing.expectEqual(@as(u64, 5), log.record_count());
    try testing.expectEqual(@as(u32, 3), log.tip().height);
    try testing.expectEqual(@as(Hash, @splat(0x13)), log.tip().hash);

    // Verify .extension intent metadata strictly binds genesis tip (both offsets == g_meta.offset).
    var scratch: [256]u8 = undefined;
    const ext_view = try log.read_at(ext_offset, &scratch);
    try testing.expectEqual(j.RecordKind.extension, ext_view.meta.kind);
    try testing.expectEqual(@as(u32, 0), ext_view.meta.height);
    try testing.expectEqual(@as(Hash, @splat(1)), ext_view.meta.hash);
    try testing.expectEqual(@as(Hash, @splat(1)), ext_view.meta.parent);
    try testing.expectEqual(g_meta.offset, ext_view.meta.parent_offset);
    try testing.expectEqual(g_meta.offset, ext_view.meta.target_offset);
    try testing.expectEqual(@as(usize, 24), ext_view.body.len);
    try testing.expectEqualStrings("ZIGAPPD1", ext_view.body[0..8]);

    // Verify each extended block sits at exact replacement_offsets and parent-chains directly.
    var want_parent_off = g_meta.offset;
    for (expected_offsets, 0..) |body_off, i| {
        const rec_off = body_off - j.record_header_bytes;
        const view = try log.read_at(rec_off, &scratch);
        try testing.expectEqual(j.RecordKind.block, view.meta.kind);
        try testing.expectEqual(@as(u32, @intCast(1 + i)), view.meta.height);
        try testing.expectEqual(group_blocks[i].hash, view.meta.hash);
        try testing.expectEqual(want_parent_off, view.meta.parent_offset);
        try testing.expectEqualSlices(u8, group_blocks[i].body, view.body);
        try testing.expectEqualSlices(
            u8,
            group_blocks[i].body,
            disk.durable[@intCast(body_off)..][0..group_blocks[i].body.len],
        );
        want_parent_off = rec_off;
    }

    // Move ahead with single append + second append_group, then reorg via rollback + replace.
    _ = try log.append(4, @splat(0x14), @splat(0x13), "single-4");
    const more = [_]Replacement{
        .{ .hash = @splat(0x15), .body = "ext-five" },
        .{ .hash = @splat(0x16), .body = "ext-six" },
    };
    try log.append_group(&more);
    try testing.expectEqual(@as(u32, 6), log.tip().height);
    try testing.expectEqual(gen_before + 3, log.generation());

    // Rollback to same height remains forbidden (no workaround permitted).
    try testing.expectError(error.InvalidRollback, log.rollback(6, @splat(0x16)));

    // Rollback into the first extension group (height 2), replace from height 1, then extend.
    _ = try log.rollback(2, @splat(0x12));
    const fork = [_]Replacement{
        .{ .hash = @splat(0x22), .body = "fork-two" },
        .{ .hash = @splat(0x23), .body = "fork-three" },
    };
    try log.replace(1, @splat(0x11), &fork);
    const post_fork = [_]Replacement{.{ .hash = @splat(0x24), .body = "fork-four" }};
    try log.append_group(&post_fork);

    disk.crash_drop_unflushed();
    var reopened = try FaultJournal.open(&disk, .{ .network = .regtest });
    try testing.expectEqual(log.tip(), reopened.tip());
    try testing.expectEqual(@as(u32, 4), reopened.tip().height);
    try testing.expectEqual(@as(Hash, @splat(0x24)), reopened.tip().hash);
    try testing.expectEqual(log.generation(), reopened.generation());
    try testing.expectEqual(log.record_count(), reopened.record_count());

    // Sequential scan yields all block, rollback, and extension records cleanly.
    var cursor = try reopened.scan_cursor();
    var ext_seen: u32 = 0;
    var rb_seen: u32 = 0;
    var blk_seen: u32 = 0;
    while (try reopened.scan(&cursor, &scratch)) |view| {
        switch (view.meta.kind) {
            .block => blk_seen += 1,
            .rollback => rb_seen += 1,
            .extension => ext_seen += 1,
        }
    }
    try testing.expectEqual(@as(u32, 3), ext_seen);
    try testing.expectEqual(@as(u32, 2), rb_seen);
    try testing.expectEqual(@as(u32, 10), blk_seen);
}

test "append_group: all byte cuts and all 3 sync failures expose only old or full group" {
    var staged: [16 * 1024]u8 = undefined;
    var stable: [16 * 1024]u8 = undefined;
    // Intent (1 sector) + 3 short blocks (3 sectors) + superblock (1 sector) = 5 sectors.
    const writes = 5 * j.sector_bytes;
    var saw_old: u32 = 0;
    var saw_new: u32 = 0;

    for (0..writes + 4) |cut| {
        var disk = FaultStore.init(&staged, &stable);
        var log = try init_base_journal(&disk, 3);
        const before_gen = log.generation();
        if (cut <= writes) {
            disk.fail_write_after_bytes = cut;
        } else {
            disk.fail_sync_countdown = @intCast(cut - writes - 1);
        }
        try testing.expectError(error.IoError, log.append_group(&group_blocks));
        try testing.expect(log.is_poisoned());
        try testing.expectEqual(@as(u32, 2), log.tip().height);

        var random = std.Random.DefaultPrng.init(0x9000 + cut);
        disk.crash_reordered(random.random());
        disk.clear_faults();
        const recovered = try FaultJournal.open(&disk, .{ .network = .regtest });
        if (recovered.tip().height == 5) {
            saw_new += 1;
            try testing.expectEqual(@as(Hash, @splat(0x13)), recovered.tip().hash);
            try testing.expectEqual(@as(u64, 7), recovered.record_count());
            try testing.expectEqual(before_gen + 1, recovered.generation());
        } else {
            saw_old += 1;
            try testing.expectEqual(@as(u32, 2), recovered.tip().height);
            try testing.expectEqual(@as(Hash, @splat(3)), recovered.tip().hash);
            try testing.expectEqual(@as(u64, 3), recovered.record_count());
            try testing.expectEqual(before_gen, recovered.generation());
        }
    }
    try testing.expect(saw_old > 0 and saw_new > 0);
}

test "append_group: preflight bounds, corrupt/forged intents, cross-magic, partial tails" {
    var staged: [24 * 1024]u8 = undefined;
    var stable: [24 * 1024]u8 = undefined;
    var disk = FaultStore.init(&staged, &stable);
    var log = try init_base_journal(&disk, 2);

    // 1. Non-poisoning preflight rejections.
    try testing.expectError(error.InvalidRollback, log.append_group(&.{}));
    var too_many: [j.replacement_max + 1]Replacement = undefined;
    for (&too_many) |*item| item.* = .{ .hash = @splat(9), .body = "x" };
    try testing.expectError(error.InvalidRollback, log.append_group(&too_many));
    const empty_body = [_]Replacement{.{ .hash = @splat(9), .body = "" }};
    try testing.expectError(error.BodyTooLarge, log.append_group(&empty_body));
    try testing.expect(!log.is_poisoned());

    // HeightOverflow and JournalFull preflight checks (non-poisoning).
    var overflow_log = log;
    overflow_log.active_tip.height = std.math.maxInt(u32) - 1;
    try testing.expectError(error.HeightOverflow, overflow_log.append_group(&group_blocks));
    try testing.expect(!overflow_log.is_poisoned());

    var full_log = log;
    full_log.count = j.max_records - 2;
    try testing.expectError(error.JournalFull, full_log.append_group(&group_blocks));
    try testing.expect(!full_log.is_poisoned());

    // 2. Commit a 1-block extension group to test on-disk corruption & forged headers.
    const ext_off = log.committed_tail();
    const single = [_]Replacement{.{ .hash = @splat(0x31), .body = "blk-two" }};
    try log.append_group(&single);
    const sb_slot: usize = @intCast(((log.generation() - 1) & 1) * j.superblock_slot_bytes);
    const saved_durable = stable;
    const saved_staged = staged;

    // 2a. Raw bit flip in committed .extension intent body -> ChecksumMismatch.
    disk.corrupt_byte(ext_off + j.record_header_bytes, 0x01);
    try expect_open_err(&disk, error.ChecksumMismatch);

    // 2b. Cross-magic forgery: ZIGFORK1 inside .extension (with valid digests!) -> CorruptRecord.
    stable = saved_durable;
    staged = saved_staged;
    overwrite_magic_and_resign(&disk, ext_off, log.generation(), "ZIGFORK1");
    try expect_open_err(&disk, error.CorruptRecord);

    // 2c. Forged .extension with target_offset != parent_offset -> CorruptRecord.
    stable = saved_durable;
    staged = saved_staged;
    const g0 = j.records_start_offset;
    std.mem.writeInt(u64, disk.durable[@intCast(ext_off + 56)..][0..8], g0, .little);
    _ = resign_record(&disk, ext_off);
    try expect_open_err(&disk, error.CorruptRecord);

    // 2d. Forged .extension with hash != parent -> CorruptRecord.
    stable = saved_durable;
    staged = saved_staged;
    disk.durable[@intCast(ext_off + 72)] ^= 0xff;
    _ = resign_record(&disk, ext_off);
    try expect_open_err(&disk, error.CorruptRecord);

    // 2e. Forged .extension with both offsets pointing to genesis instead of tip -> ParentMismatch.
    stable = saved_durable;
    staged = saved_staged;
    std.mem.writeInt(u64, disk.durable[@intCast(ext_off + 48)..][0..8], g0, .little);
    std.mem.writeInt(u64, disk.durable[@intCast(ext_off + 56)..][0..8], g0, .little);
    _ = resign_record(&disk, ext_off);
    try expect_open_err(&disk, error.ParentMismatch);

    // 2f. Forged .extension with wrong height -> HeightMismatch.
    stable = saved_durable;
    staged = saved_staged;
    std.mem.writeInt(u32, disk.durable[@intCast(ext_off + 64)..][0..4], 0, .little);
    _ = resign_record(&disk, ext_off);
    try expect_open_err(&disk, error.HeightMismatch);

    // 2g. Forged .extension with body_bytes == 0 -> CorruptRecord.
    stable = saved_durable;
    staged = saved_staged;
    std.mem.writeInt(u32, disk.durable[@intCast(ext_off + 68)..][0..4], 0, .little);
    _ = resign_record(&disk, ext_off);
    try expect_open_err(&disk, error.CorruptRecord);

    // 2h. Superblock ending directly at .extension intent (missing blocks) -> SuperblockMismatch.
    stable = saved_durable;
    staged = saved_staged;
    const ext_seal: [32]u8 = disk.durable[@intCast(ext_off + j.sector_bytes - 32)..][0..32].*;
    std.mem.writeInt(u64, disk.durable[sb_slot + 48 ..][0..8], 3, .little);
    std.mem.writeInt(u64, disk.durable[sb_slot + 56 ..][0..8], ext_off + j.sector_bytes, .little);
    std.mem.writeInt(u64, disk.durable[sb_slot + 64 ..][0..8], g0 + j.sector_bytes, .little);
    std.mem.writeInt(u32, disk.durable[sb_slot + 72 ..][0..4], 1, .little);
    @memcpy(disk.durable[sb_slot + 80 ..][0..32], &@as(Hash, @splat(2)));
    @memcpy(disk.durable[sb_slot + 112 ..][0..32], &ext_seal);
    resign_superblock(&disk, log.generation());
    try expect_open_err(&disk, error.SuperblockMismatch);

    // 2i. Cross-magic forgery: ZIGAPPD1 inside .rollback intent -> CorruptRecord.
    disk = FaultStore.init(&staged, &stable);
    var rb_log = try init_base_journal(&disk, 3);
    const rb_off = rb_log.committed_tail();
    try rb_log.replace(0, @splat(1), &single);
    overwrite_magic_and_resign(&disk, rb_off, rb_log.generation(), "ZIGAPPD1");
    try expect_open_err(&disk, error.CorruptRecord);
}

test "append_group: partial tails, stale superblock, max batch, and FileJournal" {
    var staged: [128 * 1024]u8 = undefined;
    var stable: [128 * 1024]u8 = undefined;
    const single = [_]Replacement{.{ .hash = @splat(0x31), .body = "blk-two" }};

    // Partial tails (sub-header, mid-intent, full intent, mid-staged-block) cleanly truncate.
    for ([_]u64{ 100, 256, 300, 512, 700 }) |extra| {
        var disk = FaultStore.init(&staged, &stable);
        const base_tail = try stage_unsynced_single(&disk, &single);
        disk.force_size(base_tail + extra);
        const rec = try FaultJournal.open(&disk, .{ .network = .regtest });
        try testing.expectEqual(@as(u32, 1), rec.tip().height);
        try testing.expectEqual(extra, rec.recovered_tail_bytes());
        try testing.expectEqual(base_tail, rec.committed_tail());
    }

    // Corrupt uncommitted intent body with staged block tail -> ChecksumMismatch (fail closed).
    {
        var disk = FaultStore.init(&staged, &stable);
        const base_tail = try stage_unsynced_single(&disk, &single);
        disk.corrupt_byte(base_tail + j.record_header_bytes, 0x80);
        try expect_open_err(&disk, error.ChecksumMismatch);
    }

    // Stale superblock with uncommitted bytes past intent.end -> StaleGeneration.
    {
        var disk = FaultStore.init(&staged, &stable);
        _ = try stage_unsynced_single(&disk, &single);
        disk.force_size(disk.durable_size + j.sector_bytes);
        try expect_open_err(&disk, error.StaleGeneration);
    }

    // Full replacement_max (160) batch extends in one generation + FileJournal round-trip.
    {
        var disk = FaultStore.init(&staged, &stable);
        var max_log = try init_base_journal(&disk, 1);
        var batch: [j.replacement_max]Replacement = undefined;
        for (&batch, 0..) |*item, i| {
            var h: Hash = @splat(0);
            std.mem.writeInt(u32, h[0..4], @intCast(i + 100), .little);
            item.* = .{ .hash = h, .body = "max" };
        }
        try max_log.append_group(&batch);
        try testing.expectEqual(@as(u32, j.replacement_max), max_log.tip().height);
        try testing.expectEqual(@as(u64, 3), max_log.generation());
        const reopened = try FaultJournal.open(&disk, .{ .network = .regtest });
        try testing.expectEqual(max_log.tip(), reopened.tip());

        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const file = try tmp.dir.createFile("ext.jrn", .{ .read = true, .truncate = true });
        defer file.close();
        var fj = try j.FileJournal.init(
            j.FileStore.init(file),
            .{ .network = .regtest, .journal_id = @splat(0x2a) },
        );
        _ = try fj.append(0, @splat(1), j.zero_hash, "g");
        try fj.append_group(&group_blocks);
        const fre = try j.FileJournal.open(j.FileStore.init(file), .{ .network = .regtest });
        try testing.expectEqual(@as(u32, 3), fre.tip().height);
    }
}

test "append_group: real mainnet blocks 0..6 and real NU7 blocks/txs from fixtures/nu7.zref" {
    const alloc = testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const disk_cap: usize = 256 * 1024;
    const staged = try alloc.alloc(u8, disk_cap);
    defer alloc.free(staged);
    const stable = try alloc.alloc(u8, disk_cap);
    defer alloc.free(stable);

    var disk = FaultStore.init(staged, stable);
    var log = try FaultJournal.init(&disk, .{ .network = .mainnet, .journal_id = @splat(0x77) });

    const g_raw = @embedFile("../testdata/mainnet/main-0.bin");
    const g_parsed = try block_mod.Parsed.parse(g_raw, .mainnet);
    _ = try log.append(0, g_parsed.header.hash, j.zero_hash, g_raw);

    var main_repl: [6]Replacement = undefined;
    inline for (1..7) |i| {
        const raw = @embedFile(std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{i}));
        const parsed = try block_mod.Parsed.parse(raw, .mainnet);
        main_repl[i - 1] = .{ .hash = parsed.header.hash, .body = raw };
    }
    var off_buf: [j.replacement_max]u64 = undefined;
    const main_offs = try log.replacement_offsets(&main_repl, &off_buf);
    try log.append_group(&main_repl);
    try testing.expectEqual(@as(u32, 6), log.tip().height);

    // Real NU7 blocks from fixtures/nu7.zref extended as a second durable group.
    var reader = try reference.Reader.init(zref);
    var nu7_repl: [4]Replacement = undefined;
    for (0..4) |i| {
        const rec = try reader.next();
        nu7_repl[i] = .{ .hash = rec.hash, .body = rec.bytes };
    }
    const nu7_offs = try log.replacement_offsets(&nu7_repl, &off_buf);
    try log.append_group(&nu7_repl);
    try testing.expectEqual(@as(u32, 10), log.tip().height);

    // Decode real transactions directly from durable mapped offsets and verify open() replay.
    var decoded_txs: u32 = 0;
    for (nu7_repl, nu7_offs) |item, body_off| {
        const raw = disk.durable[@intCast(body_off)..][0..item.body.len];
        const parsed = try block_mod.Parsed.parse(raw, .mainnet);
        try testing.expectEqualSlices(u8, &item.hash, &parsed.header.hash);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const parsed_tx = try tx_mod.Tx.read(&tr);
            try testing.expect(parsed_tx.raw.len > 0);
            decoded_txs += 1;
        }
    }
    try testing.expect(decoded_txs >= 4);
    try testing.expectEqual(main_offs.len, 6);

    const reopened = try FaultJournal.open(&disk, .{ .network = .mainnet });
    try testing.expectEqual(log.tip(), reopened.tip());
    try testing.expectEqual(log.generation(), reopened.generation());
    try testing.expectEqual(log.record_count(), reopened.record_count());
}
