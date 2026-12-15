//! Unit and fault-injection tests for authenticated durable state checkpoints.
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const testing = std.testing;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const journal = @import("../storage/root.zig").journal;
const subtrees = @import("../state/root.zig").subtree_index;
const host_mod = @import("host.zig");
const checkpoint = @import("state_checkpoint.zig");
const digest = @import("diagnostics/digest.zig");
const invariants = @import("diagnostics/invariants.zig");

const Trial = host_mod.Trial;
const MappedSmall = host_mod.Node(journal.FileStore, host_mod.small);
const never: u64 = std.math.maxInt(u32);
const id_a: journal.JournalId = @splat(0x41);
const id_b: journal.JournalId = @splat(0x52);

const reg_blocks = [_][]const u8{
    @embedFile("../testdata/regtest/regtest-1.bin"),
    @embedFile("../testdata/regtest/regtest-2.bin"),
    @embedFile("../testdata/regtest/regtest-3.bin"),
    @embedFile("../testdata/regtest/regtest-4.bin"),
    @embedFile("../testdata/regtest/regtest-5.bin"),
    @embedFile("../testdata/regtest/regtest-6.bin"),
};

const main_blocks = [_][]const u8{
    @embedFile("../testdata/mainnet/main-1.bin"),
    @embedFile("../testdata/mainnet/main-2.bin"),
    @embedFile("../testdata/mainnet/main-3.bin"),
    @embedFile("../testdata/mainnet/main-4.bin"),
};

fn compute_digest(node: anytype) ![32]u8 {
    var scratch: [host_mod.small.index.cells]u32 = undefined;
    assert(scratch.len >= digest.required_storage(node));
    const out = try digest.compute(node, &scratch);
    assert(out.len == 32);
    return out;
}

fn snap_path(id: journal.JournalId, buf: *[64]u8) [:0]const u8 {
    assert(id.len == 16);
    const out = checkpoint.filename(id, buf);
    assert(out.len == checkpoint.filename_len);
    return out;
}

fn flip_bit(dir: std.fs.Dir, path: [:0]const u8, offset: u64, mask: u8) !void {
    assert(mask != 0);
    const file = try dir.openFileZ(path, .{ .mode = .read_write });
    defer file.close();
    var byte: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try file.preadAll(&byte, offset));
    byte[0] ^= mask;
    try file.pwriteAll(&byte, offset);
    assert(offset < try file.getEndPos());
}

fn open_trial(
    node: *Trial,
    mem: *Trial.Memory,
    disk: *journal.FaultStore,
    id: journal.JournalId,
    dir: std.fs.Dir,
) !void {
    assert(id.len == 16);
    try node.open_with_checkpoint(mem, disk, .regtest, id, never, false, null, null, false, dir);
    assert(!node.stopped);
}

fn reopen_expect_fallback(
    mem: *Trial.Memory,
    disk: *journal.FaultStore,
    dir: std.fs.Dir,
    expected_digest: [32]u8,
    expected_height: u32,
) !void {
    assert(expected_height > 0);
    var reopened: Trial = undefined;
    try open_trial(&reopened, mem, disk, id_b, dir);
    try testing.expect(!reopened.checkpoint_restored);
    try testing.expect(!reopened.checkpoint_saved);
    try testing.expectEqual(expected_height, reopened.catalog.height);
    _ = try invariants.check(&reopened);
    _ = try invariants.check_ledger(&reopened.head, &reopened.index);
    try testing.expectEqual(expected_digest, try compute_digest(&reopened));
    assert(!reopened.stopped);
}

test "state_checkpoint: clean save and instant restore match full replay bit-for-bit" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem_a = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem_b);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try writer.open_with_checkpoint(
        mem_a,
        &disk,
        .regtest,
        id_a,
        never,
        false,
        null,
        null,
        false,
        tmp.dir,
    );
    try testing.expect(!writer.checkpoint_restored);
    for (reg_blocks[0..5]) |blk| _ = try writer.accept(blk, never);
    const want_report = try invariants.check(&writer);
    const want_ledger = try invariants.check_ledger(&writer.head, &writer.index);
    const want_digest = try compute_digest(&writer);
    const want_gen = writer.index.stamp.generation;
    try writer.save_checkpoint();
    try testing.expect(writer.checkpoint_saved);

    // Verify on-disk sidecar name and 0o600 regular-file hardening.
    var path_buf: [64]u8 = undefined;
    const path = snap_path(id_a, &path_buf);
    const file = try tmp.dir.openFileZ(path, .{ .mode = .read_only });
    defer file.close();
    const info = try p.fstat(file.handle);
    try testing.expect(p.S.ISREG(info.mode));
    try testing.expectEqual(@as(u32, 0o600), info.mode & 0o7777);
    try testing.expectEqual(@as(usize, 1), info.nlink);
    try testing.expectEqual(p.geteuid(), info.uid);

    // Reopen into fresh memory and verify instant restore matches bit-for-bit.
    var restored: Trial = undefined;
    try restored.open_with_checkpoint(
        mem_b,
        &disk,
        .regtest,
        id_b,
        never,
        false,
        null,
        null,
        false,
        tmp.dir,
    );
    try testing.expect(restored.checkpoint_restored);
    try testing.expect(restored.checkpoint_saved);
    try testing.expectEqual(want_gen, restored.index.stamp.generation);
    try testing.expectEqual(want_report, try invariants.check(&restored));
    try testing.expectEqual(
        want_ledger,
        try invariants.check_ledger(&restored.head, &restored.index),
    );
    try testing.expectEqual(want_digest, try compute_digest(&restored));

    // Restored node accepts further blocks cleanly and marks checkpoint dirty.
    _ = try restored.accept(reg_blocks[5], never);
    try testing.expect(!restored.checkpoint_saved);
    try testing.expectEqual(@as(u32, 6), restored.catalog.height);
    _ = try invariants.check(&restored);
}

test "state_checkpoint: mapped mainnet file store save and restore" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(MappedSmall.Memory);
    defer testing.allocator.destroy(mem);

    const log_file = try tmp.dir.createFile("main.log", .{ .read = true, .mode = 0o600 });
    defer log_file.close();
    const map = try p.mmap(
        null,
        1024 * 1024,
        p.PROT.READ,
        .{ .TYPE = .SHARED },
        log_file.handle,
        0,
    );
    defer p.munmap(map);

    var node: MappedSmall = undefined;
    try node.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_a,
        never,
        false,
        map,
        null,
        false,
        tmp.dir,
    );
    for (main_blocks) |blk| _ = try node.accept(blk, never);
    const want_digest = try compute_digest(&node);
    const want_report = try invariants.check(&node);
    try node.save_checkpoint();

    var reopened: MappedSmall = undefined;
    try reopened.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_b,
        never,
        false,
        map,
        null,
        false,
        tmp.dir,
    );
    try testing.expect(reopened.checkpoint_restored);
    try testing.expectEqual(want_report, try invariants.check(&reopened));
    try testing.expectEqual(want_digest, try compute_digest(&reopened));
}

test "state_checkpoint: 1-bit tamper in header, state, index, scripts, or trailer falls back" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try open_trial(&writer, mem, &disk, id_a, tmp.dir);
    for (reg_blocks[0..4]) |blk| _ = try writer.accept(blk, never);
    const want_digest = try compute_digest(&writer);
    try writer.save_checkpoint();

    var path_buf: [64]u8 = undefined;
    const path = snap_path(id_a, &path_buf);
    const file_len = blk: {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_only });
        defer f.close();
        break :blk try f.getEndPos();
    };
    const state_off: u64 = checkpoint.header_bytes;
    const index_off: u64 = state_off + @sizeOf(@TypeOf(writer.head));
    const undo_tail_off: u64 = file_len - checkpoint.checksum_bytes - 1;
    const trailer_off: u64 = file_len - 1;

    const tamper_offsets = [_]u64{
        0, // magic
        8, // format_version
        12, // network
        16, // modern
        17, // provenance
        20, // journal_id
        36, // tip_height
        40, // tip_hash
        80, // committed_tail
        128, // layout_hash
        176, // undo_frames
        state_off + 16, // ledger.State payload
        index_off + 2, // sparse cell slot
        index_off + 4 + 37, // sparse cell tag byte (illegal enum or flip)
        index_off + 12, // sparse cell key payload
        undo_tail_off, // undo window payload
        trailer_off, // BLAKE2b checksum trailer
    };

    for (tamper_offsets) |off| {
        try flip_bit(tmp.dir, path, off, 0x04);
        try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 4);
        // Flip bit back so each test isolates a single-bit tamper.
        try flip_bit(tmp.dir, path, off, 0x04);
    }

    // Restoring untouched snapshot succeeds again.
    var clean: Trial = undefined;
    try open_trial(&clean, mem, &disk, id_b, tmp.dir);
    try testing.expect(clean.checkpoint_restored);
    try testing.expectEqual(want_digest, try compute_digest(&clean));
}

test "state_checkpoint: hardening rejects symlink, hardlink, permissions, truncation, extra byte" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try open_trial(&writer, mem, &disk, id_a, tmp.dir);
    for (reg_blocks[0..3]) |blk| _ = try writer.accept(blk, never);
    const want_digest = try compute_digest(&writer);
    var path_buf: [64]u8 = undefined;
    const path = snap_path(id_a, &path_buf);

    // Symlink at snapshot path -> fails closed and falls back.
    try tmp.dir.symLink("absent", path, .{});
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);
    try tmp.dir.deleteFileZ(path);

    // Write valid snapshot, then test hardlink and loose permissions.
    try writer.save_checkpoint();
    try p.linkat(tmp.dir.fd, path, tmp.dir.fd, "hardlink-extra", 0);
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);
    try tmp.dir.deleteFile("hardlink-extra");

    {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_write });
        defer f.close();
        try f.chmod(0o640);
    }
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);

    // Restore 0o600 and append one trailing byte -> SnapshotLength fallback.
    const orig_len = blk: {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_write });
        defer f.close();
        try f.chmod(0o600);
        const end = try f.getEndPos();
        try f.pwriteAll(&[_]u8{0}, end);
        break :blk end;
    };
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);

    // Truncate by 1 byte -> SnapshotLength fallback.
    {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_write });
        defer f.close();
        try f.setEndPos(orig_len - 1);
    }
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);

    // Truncate to 32 bytes (< header) -> SnapshotLength fallback.
    {
        const f = try tmp.dir.openFileZ(path, .{ .mode = .read_write });
        defer f.close();
        try f.setEndPos(32);
    }
    try reopen_expect_fallback(mem, &disk, tmp.dir, want_digest, 3);
}

test "state_checkpoint: stale snapshot after new block falls back, rollback invalidates snapshot" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try open_trial(&writer, mem, &disk, id_a, tmp.dir);
    for (reg_blocks[0..3]) |blk| _ = try writer.accept(blk, never);
    try writer.save_checkpoint();

    // Accept block 4 without saving -> stale snapshot on disk must fall back cleanly.
    _ = try writer.accept(reg_blocks[3], never);
    try testing.expect(!writer.checkpoint_saved);
    const digest_4 = try compute_digest(&writer);
    try reopen_expect_fallback(mem, &disk, tmp.dir, digest_4, 4);

    // Save snapshot at height 4, then rollback to height 2 -> snapshot file is deleted.
    try writer.save_checkpoint();
    var path_buf: [64]u8 = undefined;
    const path = snap_path(id_a, &path_buf);
    const saved_snap = try tmp.dir.readFileAlloc(testing.allocator, path, 4 * 1024 * 1024);
    defer testing.allocator.free(saved_snap);

    try writer.rollback(2, never);
    try testing.expect(!writer.checkpoint_saved);
    try testing.expectError(error.FileNotFound, tmp.dir.openFileZ(path, .{ .mode = .read_only }));
    const digest_2 = try compute_digest(&writer);

    // Even if the pre-rollback snapshot is resurrected on disk, reopen must reject it.
    {
        const f = try tmp.dir.createFileZ(path, .{ .mode = 0o600 });
        defer f.close();
        try f.writeAll(saved_snap);
    }
    try reopen_expect_fallback(mem, &disk, tmp.dir, digest_2, 2);

    // Saving at rolled-back height 2 restores cleanly on reopen.
    try writer.save_checkpoint();
    var restored: Trial = undefined;
    try open_trial(&restored, mem, &disk, id_b, tmp.dir);
    try testing.expect(restored.checkpoint_restored);
    try testing.expectEqual(@as(u32, 2), restored.catalog.height);
    try testing.expectEqual(digest_2, try compute_digest(&restored));
}

test "state_checkpoint: subtree entries round-trip and detect corruption" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try open_trial(&writer, mem, &disk, id_a, tmp.dir);
    _ = try writer.accept(reg_blocks[0], never);
    _ = try writer.accept(reg_blocks[1], never);

    // Inject a synthetic completed Sapling subtree entry aligned with leaf count for round-trip.
    writer.head.notes.s.leaf_count = subtrees.leaves;
    var delta = subtrees.none;
    subtrees.complete(&delta, .sapling, subtrees.leaves, @splat(0x07));
    writer.memory.subtrees.publish(2, &delta);

    const tip = writer.log.tip();
    const binding: checkpoint.Binding = .{
        .network = .regtest,
        .modern = false,
        .journal_id = id_a,
        .tip_height = tip.height,
        .tip_hash = tip.hash,
        .tip_block_offset = tip.block_offset,
        .committed_tail = writer.log.committed_tail(),
        .record_count = writer.log.record_count(),
        .journal_generation = writer.log.generation(),
    };
    try checkpoint.save(
        tmp.dir,
        binding,
        .full,
        &writer.head,
        &writer.memory.subtrees,
        &writer.index,
        &writer.memory.banks[writer.side].undo,
        id_a,
        0,
    );

    var loaded_head: @TypeOf(writer.head) = undefined;
    var loaded_index: @TypeOf(writer.index) = undefined;
    mem.subtrees.reset();
    const prov = try checkpoint.load(
        tmp.dir,
        binding,
        false,
        &loaded_head,
        &mem.subtrees,
        &mem.banks[1].index,
        &loaded_index,
        &mem.banks[1].undo,
        0,
    );
    try testing.expectEqual(checkpoint.Provenance.full, prov);
    try testing.expectEqual(@as(u32, 1), mem.subtrees.counts[0]);
    try testing.expectEqual(@as(u32, 2), mem.subtrees.entries[0][0].end_height);
    try testing.expectEqual(@as(u8, 0x07), mem.subtrees.entries[0][0].root[0]);

    // Flip 1 bit in the serialized subtree entry -> ChecksumMismatch.
    var path_buf: [64]u8 = undefined;
    const path = snap_path(id_a, &path_buf);
    const sub_off: u64 = checkpoint.header_bytes + @sizeOf(@TypeOf(writer.head));
    try flip_bit(tmp.dir, path, sub_off, 0x01);
    try testing.expectError(
        error.ChecksumMismatch,
        checkpoint.load(
            tmp.dir,
            binding,
            false,
            &loaded_head,
            &mem.subtrees,
            &mem.banks[1].index,
            &loaded_index,
            &mem.banks[1].undo,
            0,
        ),
    );
}

test "state_checkpoint: restored undo window serves recent fork without genesis replay" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem_a = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem_b);

    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);

    var writer: Trial = undefined;
    try open_trial(&writer, mem_a, &disk, id_a, tmp.dir);
    for (reg_blocks[0..5]) |blk| _ = try writer.accept(blk, never);
    try testing.expectEqual(@as(u32, 5), writer.memory.banks[writer.side].undo.retained_blocks());
    try writer.save_checkpoint();

    // Reopen into fresh memory and verify recent fork hits undo cache with zero replays.
    var restored: Trial = undefined;
    try open_trial(&restored, mem_b, &disk, id_b, tmp.dir);
    try testing.expect(restored.checkpoint_restored);
    try testing.expectEqual(
        @as(u32, 5),
        restored.memory.banks[restored.side].undo.retained_blocks(),
    );
    const lease = try restored.open_fork(3, never);
    try testing.expectEqual(@as(u64, 1), restored.fork_cache_hits);
    try testing.expectEqual(@as(u64, 0), restored.fork_replays);
    try testing.expectEqual(@as(u32, 3), restored.memory.candidate.head.chain.height);
    try testing.expect(restored.cancel_fork(lease));

    // Continuing after restart preserves contiguous undo capture across new blocks.
    _ = try restored.accept(reg_blocks[5], never);
    try testing.expectEqual(
        @as(u32, 6),
        restored.memory.banks[restored.side].undo.retained_blocks(),
    );
    const lease2 = try restored.open_fork(4, never);
    try testing.expectEqual(@as(u64, 2), restored.fork_cache_hits);
    try testing.expectEqual(@as(u64, 0), restored.fork_replays);
    try testing.expect(restored.cancel_fork(lease2));
}

test "state_checkpoint: fast_sync provenance rejected by full session and verify bypasses snap" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const mem = try testing.allocator.create(MappedSmall.Memory);
    defer testing.allocator.destroy(mem);

    const log_file = try tmp.dir.createFile("main.log", .{ .read = true, .mode = 0o600 });
    defer log_file.close();
    const map = try p.mmap(
        null,
        1024 * 1024,
        p.PROT.READ,
        .{ .TYPE = .SHARED },
        log_file.handle,
        0,
    );
    defer p.munmap(map);

    var writer: MappedSmall = undefined;
    try writer.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_a,
        never,
        false,
        map,
        null,
        true,
        tmp.dir,
    );
    for (main_blocks) |blk| _ = try writer.accept(blk, never);
    const want_digest = try compute_digest(&writer);
    // Persist with explicit fast_sync provenance to simulate a checkpointed fast-sync tip.
    writer.provenance = .fast_sync;
    try writer.save_checkpoint();

    // Fast-sync session accepts fast_sync snapshot and preserves its provenance tag.
    var fast_node: MappedSmall = undefined;
    try fast_node.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_b,
        never,
        false,
        map,
        null,
        true,
        tmp.dir,
    );
    try testing.expect(fast_node.checkpoint_restored);
    try testing.expectEqual(checkpoint.Provenance.fast_sync, fast_node.provenance);
    try testing.expectEqual(want_digest, try compute_digest(&fast_node));

    // Non-fast-sync session must reject fast_sync snapshot and fall back to full replay.
    var full_node: MappedSmall = undefined;
    try full_node.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_b,
        never,
        false,
        map,
        null,
        false,
        tmp.dir,
    );
    try testing.expect(!full_node.checkpoint_restored);
    try testing.expectEqual(checkpoint.Provenance.full, full_node.provenance);
    try testing.expectEqual(want_digest, try compute_digest(&full_node));

    // Upgrading to a full checkpoint preserves .full provenance even under fast_sync,
    // while checkpoint_dir == null (used by CLI verify) never restores any snapshot.
    try full_node.save_checkpoint();
    var fast_full: MappedSmall = undefined;
    try fast_full.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_b,
        never,
        false,
        map,
        null,
        true,
        tmp.dir,
    );
    try testing.expect(fast_full.checkpoint_restored);
    try testing.expectEqual(checkpoint.Provenance.full, fast_full.provenance);

    var verify_node: MappedSmall = undefined;
    try verify_node.open_with_checkpoint(
        mem,
        journal.FileStore.init(log_file),
        .mainnet,
        id_b,
        never,
        false,
        map,
        null,
        false,
        null,
    );
    try testing.expect(!verify_node.checkpoint_restored);
    try testing.expectEqual(want_digest, try compute_digest(&verify_node));
}
