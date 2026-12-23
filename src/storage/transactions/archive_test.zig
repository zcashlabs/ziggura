//! Deterministic tests for `archive.zig`:
//! - Production virtual-scale layout math, bind/overlap checks, and zero-RSS tail guarantee.
//! - Real Mainnet blocks `0..=9` (`testdata/main-*.bin`) and `append_from_window` parity.
//! - Real Mainnet `fixtures/nu7.zref` (401 NU6.3/NU7 blocks loaded at runtime in tests only).
//! - Tiny capacities, mid-block malformed atomicity, stale/divergent catalog & unwind checks,
//!   and bounded `max_chain_probes` (`error.ProbeLimit`, zero false negatives).
//! - Mapped `u64` catalog with holes, NU8 v7 typed blocks, cross-block & in-block duplicate
//!   txid shadowing + unwind restoration, and exact 64-bit fingerprint collision handling.
//! - Deterministic 200-step seeded property test checked against a full-catalog oracle.

const std = @import("std");
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../catalog.zig");
const rules = @import("../../chain/root.zig").rules;
const reference = @import("../../testing/root.zig").reference;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const v7 = @import("../../chain/root.zig").v7;
const tx_lookup = @import("lookup.zig");
const tx_window = @import("window.zig");
const archive = @import("archive.zig");
const Random = @import("../../common/root.zig").seed.Random;

const Archive = archive.Archive;

fn init_bound(buf: []u8, lim: archive.Limits, seed: u64) !Archive {
    const req = try archive.needed_bytes(lim);
    return Archive.init(try archive.bind(buf[0..req], lim), seed);
}

fn build_v1_coinbase(buf: []u8, tag: u32, extra: u32) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 1);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(8);
    try w.int(u32, tag);
    try w.int(u32, extra);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, 1_000_000);
    try w.put(&.{ 1, 0x51, 0, 0, 0, 0 });
    return w.written();
}

fn build_v5_tx(buf: []u8, prev: tx.OutPoint, amount: u64, sig_byte: u8) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, rules.Epoch.nu5.branch());
    try w.put(&.{ 0, 0, 0, 0, 0, 0, 0, 0, 1 });
    try w.put(&prev.hash);
    try w.int(u32, prev.index);
    try w.put(&.{ 1, sig_byte });
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51, 0, 0, 0 });
    return w.written();
}

fn build_v7_spend(buf: []u8, leg_prev: tx.OutPoint, pq_prev: tx.OutPoint) ![]const u8 {
    var tr_buf: [256]u8 = undefined;
    var tw = c.Writer{ .bytes = &tr_buf };
    try tw.compact(1);
    try tw.put(&leg_prev.hash);
    try tw.int(u32, leg_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.put(&.{ 0, 1 });
    try tw.put(&pq_prev.hash);
    try tw.int(u32, pq_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(1);
    try tw.int(u64, 5_000);
    try tw.put(&.{ v7.pq_format_0, v7.pq_scheme_bonsai });
    try tw.put(&c.sha256d("tx-archive-v7-out"));
    try tw.int(u32, 0);
    const tr = tw.written();

    const tr_auth = [_]u8{
        0x01, v7.sighash_variant_0, 0x00, 0x01, v7.sighash_variant_0, 0x01, 0x51,
    };
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.put(&.{ 2, v7.bundle_transparent, 0 });
    try w.int(i64, 1_000);
    try w.put(&.{ v7.bundle_fee, 0 });
    try w.int(i64, -1_000);
    try w.put(&.{ 1, v7.bundle_transparent, 0 });
    try w.compact(tr.len);
    try w.put(tr);
    try w.put(&.{ 1, v7.bundle_transparent, 0 });
    try w.compact(tr_auth.len);
    try w.put(&tr_auth);
    return w.written();
}

fn build_regtest_block(buf: []u8, parent: c.Hash, time: u32, txs: []const []const u8) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(i32, 4);
    try w.put(&parent);
    try w.put(&@as([64]u8, @splat(0)));
    try w.int(u32, time);
    try w.int(u32, 0x200f_0f0f);
    try w.int(u32, time);
    try w.put(&@as([28]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(txs.len);
    for (txs) |raw_tx| try w.put(raw_tx);
    return w.written();
}

fn tx_ids_of(raw_tx: []const u8) !digest.Ids {
    var r = try c.Reader.init(raw_tx);
    const decoded = try block_tx.BlockTx.read(&r);
    try testing.expectEqual(@as(u32, 0), r.left());
    return decoded.ids();
}

fn publish_regtest(cat: *catalog.Catalog, time: u32, txs: []const []const u8) !void {
    var buf: [4096]u8 = undefined;
    const raw = try build_regtest_block(&buf, cat.tip(), time, txs);
    const parsed = try block.Parsed.parse(raw, .regtest);
    try cat.reserve(&parsed, raw.len);
    cat.publish(&parsed, raw);
}

fn oracle_lookup(cat: *const catalog.Catalog, txid: c.Hash, auth_opt: ?c.Hash) !?tx_lookup.RawTx {
    for (0..cat.height + 1) |i| {
        const h = cat.height - @as(u32, @intCast(i));
        const hit = if (auth_opt) |auth|
            try tx_window.scan_block_for_wtx(cat, h, txid, auth)
        else
            try tx_window.scan_block_for_tx(cat, h, txid);
        if (hit) |found| return found;
    }
    return null;
}

test "tx_archive: production layout math, bind validation, overlap checks, and zero-RSS tails" {
    const prod = try archive.needed_bytes(.{});
    try testing.expectEqual(@as(usize, 7 + (1 << 21) * 4 + (1 << 23) * 36 + (1 << 26) * 16), prod);
    const max_sz = try archive.needed_bytes(.{
        .buckets = archive.max_buckets,
        .entries = archive.max_entries,
        .blocks = archive.max_blocks,
    });
    try testing.expect(max_sz > prod);

    const bad = [_]archive.Limits{
        .{ .buckets = 0, .entries = 8, .blocks = 4 },
        .{ .buckets = 2, .entries = 8, .blocks = 4 },
        .{ .buckets = 6, .entries = 8, .blocks = 4 },
        .{ .buckets = archive.max_buckets * 2, .entries = 8, .blocks = 4 },
        .{ .buckets = 4, .entries = 0, .blocks = 4 },
        .{ .buckets = 4, .entries = archive.max_entries + 1, .blocks = 4 },
        .{ .buckets = 4, .entries = 8, .blocks = 0 },
        .{ .buckets = 4, .entries = 8, .blocks = archive.max_blocks + 1 },
    };
    for (bad) |lim| try testing.expectError(error.InvalidConfig, archive.needed_bytes(lim));
    const lim: archive.Limits = .{ .buckets = 16, .entries = 64, .blocks = 32 };
    const req = try archive.needed_bytes(lim);
    var raw_buf: [4096]u8 = @splat(0xdd);
    try testing.expectError(error.BufferTooSmall, archive.bind(raw_buf[0 .. req - 1], lim));
    const st = try archive.bind(raw_buf[3 .. 3 + req], lim);
    for (std.mem.sliceAsBytes(st.entries)) |b| try testing.expectEqual(@as(u8, 0xdd), b);
    for (std.mem.sliceAsBytes(st.blocks)) |b| try testing.expectEqual(@as(u8, 0xdd), b);
    const alias: []u32 = @ptrCast(@alignCast(std.mem.sliceAsBytes(st.blocks)[0..64]));
    try testing.expectError(
        error.OverlappingStorage,
        Archive.init(.{ .heads = alias, .entries = st.entries, .blocks = st.blocks }, 1),
    );
    var arch = try Archive.init(st, 0x1234);
    arch.check_invariants();
    try testing.expect(!arch.has_tip() and arch.tip_height() == null and arch.count() == 0);
    var cat_entries: [8]catalog.Entry = undefined;
    var cat_bytes: [16 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    var cb_buf: [128]u8 = undefined;
    try publish_regtest(&cat, 1001, &.{try build_v1_coinbase(&cb_buf, 1, 1)});
    try publish_regtest(&cat, 1002, &.{try build_v1_coinbase(&cb_buf, 2, 1)});
    try arch.rebuild_from_catalog(&cat);
    try arch.unwind_to(&cat, 1);
    arch.clear();
    arch.check_invariants();
    for (std.mem.sliceAsBytes(st.entries[3..])) |b| try testing.expectEqual(@as(u8, 0xdd), b);
    for (std.mem.sliceAsBytes(st.blocks[3..])) |b| try testing.expectEqual(@as(u8, 0xdd), b);
}

fn verify_mainnet_txs(
    arch: *const Archive,
    cat: *const catalog.Catalog,
    blocks: []const []const u8,
) !void {
    var total: u32 = 0;
    for (blocks, 0..) |raw, h_u| {
        const h: u32 = @intCast(h_u);
        const parsed = try block.Parsed.parse(raw, .mainnet);
        total += parsed.count;
        try testing.expectEqual(@as(?u32, parsed.count), arch.block_tx_count(h));
        try testing.expectEqual(@as(?u32, total), arch.cumulative_tx_count(h));
        var r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            const btx = try block_tx.BlockTx.read(&r);
            const ids = btx.ids();
            const got = (try arch.lookup_raw(cat, ids.txid)).?;
            try testing.expectEqual(h, got.location.height);
            try testing.expectEqual(@as(u32, @intCast(ti)), got.location.tx_index);
            try testing.expectEqualSlices(u8, btx.raw_bytes(), got.bytes);
            const got_w = (try arch.lookup_wtx_raw(cat, ids.txid, ids.auth)).?;
            try testing.expectEqualSlices(u8, btx.raw_bytes(), got_w.bytes);
        }
    }
    try testing.expectEqual(@as(?tx_lookup.RawTx, null), try arch.lookup_raw(cat, @splat(0xfe)));
    try testing.expectEqual(@as(?u32, null), arch.cumulative_tx_count(@intCast(blocks.len)));
}

test "tx_archive: Mainnet blocks 0..9 exact lookup and append_from_window parity" {
    const main_blocks = [_][]const u8{
        @embedFile(
            "../../testdata/mainnet/main-0.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-1.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-2.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-3.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-4.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-5.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-6.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-7.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-8.bin",
        ),
        @embedFile(
            "../../testdata/mainnet/main-9.bin",
        ),
    };
    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [64 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.mainnet, &cat_entries, &cat_bytes);
    for (main_blocks[1..]) |raw| {
        const parsed = try block.Parsed.parse(raw, .mainnet);
        try cat.reserve(&parsed, raw.len);
        cat.publish(&parsed, raw);
    }

    const lim: archive.Limits = .{ .buckets = 32, .entries = 64, .blocks = 16 };
    var buf_a: [4096]u8 = undefined;
    var buf_b: [4096]u8 = undefined;
    var arch_a = try init_bound(&buf_a, lim, 0xaaaa);
    var arch_b = try init_bound(&buf_b, lim, 0xaaaa);
    try arch_a.rebuild_from_catalog(&cat);
    arch_a.check_invariants();

    const WinMem = tx_window.Memory(.{
        .per_bank = .{ .blocks = 16, .entries = 64, .slots = 128 },
    });
    var win_mem: WinMem = undefined;
    var win = win_mem.init(0xbbbb);
    for (0..10) |h_u| {
        const h: u32 = @intCast(h_u);
        _ = try win.append_from_catalog(&cat, h);
        try arch_b.append_from_window(&cat, &win, h);
    }
    arch_b.check_invariants();

    try testing.expectEqual(arch_a.count(), arch_b.count());
    try testing.expectEqualSlices(u32, arch_a.heads, arch_b.heads);
    try testing.expectEqualSlices(
        u8,
        std.mem.sliceAsBytes(arch_a.entries[0..arch_a.count()]),
        std.mem.sliceAsBytes(arch_b.entries[0..arch_b.count()]),
    );
    try testing.expectEqualSlices(
        u8,
        std.mem.sliceAsBytes(arch_a.blocks[0..arch_a.block_count]),
        std.mem.sliceAsBytes(arch_b.blocks[0..arch_b.block_count]),
    );
    try verify_mainnet_txs(&arch_a, &cat, &main_blocks);
    // Compare the entire block hash before using a common ancestor.
    arch_a.blocks[4].hash[31] ^= 1;
    try testing.expectError(error.CatalogMismatch, arch_a.unwind_to(&cat, 4));
    try testing.expectEqual(@as(?u32, 9), arch_a.tip_height());
    arch_a.blocks[4].hash[31] ^= 1;
    arch_a.check_invariants();
    try testing.expectError(error.UnexpectedHeight, arch_b.append_from_window(&cat, &win, 9));
}

test "tx_archive: real Mainnet fixtures/nu7.zref (401 NU6.3/NU7 blocks) lookup and unwind" {
    const alloc = testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const cat_entries = try alloc.alloc(catalog.Entry, reference.count + 2);
    defer alloc.free(cat_entries);
    const cat_bytes = try alloc.alloc(u8, reference.file_size + 64 * 1024);
    defer alloc.free(cat_bytes);
    const scratch = try alloc.alloc(u8, c.max_block);
    defer alloc.free(scratch);

    var cat = try catalog.Catalog.init(.mainnet, cat_entries, cat_bytes);
    var reader = try reference.Reader.init(zref);
    var pre_id: c.Hash = undefined;
    var post_id: c.Hash = undefined;
    var post_raw: []const u8 = undefined;
    var total_txs: u32 = 1;

    for (0..reference.count) |i| {
        const rec = try reader.next();
        @memcpy(scratch[0..rec.bytes.len], rec.bytes);
        const tip = cat.tip();
        @memcpy(scratch[4..36], &tip);
        const blk = scratch[0..rec.bytes.len];
        const parsed = try block.Parsed.parse(blk, .mainnet);
        try cat.reserve(&parsed, blk.len);
        cat.publish(&parsed, blk);
        total_txs += parsed.count;
        if (i == 10 or i == 150) {
            var r = try c.Reader.init(parsed.transactions);
            const btx = try block_tx.BlockTx.read(&r);
            if (i == 10) pre_id = btx.ids().txid else {
                post_id = btx.ids().txid;
                post_raw = rec.bytes[parsed.header.raw.len..];
            }
        }
    }

    const lim: archive.Limits = .{ .buckets = 4096, .entries = 16_384, .blocks = 512 };
    const arch_buf = try alloc.alloc(u8, try archive.needed_bytes(lim));
    defer alloc.free(arch_buf);
    var arch = try init_bound(arch_buf, lim, 0x7777);
    try arch.rebuild_from_catalog(&cat);
    arch.check_invariants();
    try testing.expectEqual(total_txs, arch.count());
    try testing.expectEqual(@as(u32, reference.count), arch.tip_height().?);

    try testing.expectEqual(@as(u32, 11), (try arch.lookup_raw(&cat, pre_id)).?.location.height);
    const post_hit = (try arch.lookup_raw(&cat, post_id)).?;
    try testing.expectEqual(@as(u32, 151), post_hit.location.height);
    try testing.expect(std.mem.indexOf(u8, post_raw, post_hit.bytes) != null);

    cat.rewind(100);
    try arch.unwind_to(&cat, 100);
    arch.check_invariants();
    try testing.expectEqual(@as(?tx_lookup.RawTx, null), try arch.lookup_raw(&cat, post_id));
    try testing.expectEqual(@as(u32, 11), (try arch.lookup_raw(&cat, pre_id)).?.location.height);
}

test "tx_archive: tiny capacities, failure atomicity, stale catalog, and ProbeLimit" {
    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    var cb1: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    var tx2: [256]u8 = undefined;
    const raw_cb1 = try build_v1_coinbase(&cb1, 10, 1);
    const raw_cb2 = try build_v1_coinbase(&cb2, 11, 1);
    const raw_tx2 = try build_v5_tx(&tx2, .{ .hash = @splat(0x21), .index = 0 }, 50_000, 0x51);
    const id_cb1 = (try tx_ids_of(raw_cb1)).txid;
    try publish_regtest(&cat, 2001, &.{raw_cb1});
    try publish_regtest(&cat, 2002, &.{ raw_cb2, raw_tx2 });

    var tiny_buf: [512]u8 = undefined;
    var arch = try init_bound(&tiny_buf, .{ .buckets = 4, .entries = 3, .blocks = 2 }, 9);
    try testing.expectError(error.EmptyIndex, arch.lookup_raw(&cat, id_cb1));
    try testing.expectError(error.UnexpectedHeight, arch.append_from_catalog(&cat, 1));
    try arch.append_from_catalog(&cat, 0);
    try arch.append_from_catalog(&cat, 1);
    try testing.expectError(error.BlockCapacity, arch.append_from_catalog(&cat, 2));
    try testing.expectEqual(@as(u32, 2), arch.count());
    arch.check_invariants();

    var tiny_e_buf: [512]u8 = undefined;
    var arch_e = try init_bound(&tiny_e_buf, .{ .buckets = 4, .entries = 3, .blocks = 4 }, 9);
    try arch_e.append_from_catalog(&cat, 0);
    try arch_e.append_from_catalog(&cat, 1);
    try testing.expectError(error.EntryCapacity, arch_e.append_from_catalog(&cat, 2));
    try testing.expectEqual(@as(u32, 1), arch_e.tip_height().?);
    try testing.expectError(error.CatalogMismatch, arch_e.lookup_raw(&cat, id_cb1));
    try testing.expectError(error.EntryCapacity, arch_e.rebuild_from_catalog(&cat));
    try testing.expect(!arch_e.has_tip());
    arch_e.check_invariants();

    // Mid-block malformed tx rolls back partial entries atomically.
    var ok_buf: [2048]u8 = undefined;
    var arch_m = try init_bound(&ok_buf, .{ .buckets = 8, .entries = 32, .blocks = 8 }, 7);
    try arch_m.append_from_catalog(&cat, 0);
    try arch_m.append_from_catalog(&cat, 1);
    const saved_heads = arch_m.heads[0..8].*;
    const b2_off: usize = @intCast(cat.entries[2].start);
    const b2_len: usize = cat.entries[2].len;
    const saved_byte = cat_bytes[b2_off + b2_len - 1];
    cat_bytes[b2_off + b2_len - 1] = 0xff;
    try testing.expectError(error.Truncated, arch_m.append_from_catalog(&cat, 2));
    try testing.expectEqualSlices(u32, &saved_heads, arch_m.heads);
    try testing.expectEqual(@as(u32, 1), arch_m.tip_height().?);
    arch_m.check_invariants();
    cat_bytes[b2_off + b2_len - 1] = saved_byte;

    try check_probe_limit_exhaustion();
}

fn check_probe_limit_exhaustion() !void {
    const alloc = testing.allocator;
    const n_blocks: u32 = 1_100;
    const cat_entries = try alloc.alloc(catalog.Entry, n_blocks + 2);
    defer alloc.free(cat_entries);
    const cat_bytes = try alloc.alloc(u8, 400 * 1024);
    defer alloc.free(cat_bytes);
    var cat = try catalog.Catalog.init(.regtest, cat_entries, cat_bytes);
    var cb_buf: [128]u8 = undefined;
    for (1..n_blocks + 1) |h| {
        const raw_cb = try build_v1_coinbase(&cb_buf, @intCast(h), 0xaa);
        try publish_regtest(&cat, 3000 + @as(u32, @intCast(h)), &.{raw_cb});
    }
    const lim: archive.Limits = .{ .buckets = 4, .entries = 1200, .blocks = 1200 };
    const abuf = try alloc.alloc(u8, try archive.needed_bytes(lim));
    defer alloc.free(abuf);
    var arch = try init_bound(abuf, lim, 0x5555);
    try arch.rebuild_from_catalog(&cat);
    arch.check_invariants();

    var oldest_slot: u32 = 0;
    var newest_slot: u32 = 0;
    var found_over = false;
    for (arch.heads) |head| {
        var slot = head;
        var len: u32 = 0;
        while (slot != archive.none) : (len += 1) {
            if (len == 0) newest_slot = slot;
            oldest_slot = slot;
            slot = arch.entries[slot - 1].next;
        }
        if (len > archive.max_chain_probes) {
            found_over = true;
            break;
        }
    }
    try testing.expect(found_over);
    const newest_h = arch.entries[newest_slot - 1].height;
    const oldest_h = arch.entries[oldest_slot - 1].height;
    const newest_p = try block.Parsed.parse(try cat.at(newest_h), .regtest);
    var rn = try c.Reader.init(newest_p.transactions);
    const newest_id = (try block_tx.BlockTx.read(&rn)).ids().txid;
    const oldest_p = try block.Parsed.parse(try cat.at(oldest_h), .regtest);
    var ro = try c.Reader.init(oldest_p.transactions);
    const oldest_id = (try block_tx.BlockTx.read(&ro)).ids().txid;
    try testing.expectEqual(newest_h, (try arch.lookup_raw(&cat, newest_id)).?.location.height);
    try testing.expectError(error.ProbeLimit, arch.lookup_raw(&cat, oldest_id));
}

fn check_fp_collisions(arch: *Archive, cat: *const catalog.Catalog, target_id: c.Hash) !void {
    // Graft target_id's 64-bit fingerprint onto a newer entry in its bucket -> rejects false hit!
    const fp = archive.fingerprint_txid(arch.seed, &target_id);
    const b: u32 = @as(u32, @truncate(fp)) & arch.bucket_mask;
    const head_slot = arch.heads[b];
    try testing.expect(head_slot != archive.none);
    const saved = arch.entries[head_slot - 1].fingerprint;
    arch.entries[head_slot - 1].fingerprint = fp;
    try testing.expectEqual(@as(u32, 1), (try arch.lookup_raw(cat, target_id)).?.location.height);
    arch.entries[head_slot - 1].fingerprint = saved;

    // Absent txid matching an entry's 64-bit fingerprint returns null (zero false positive).
    const absent: c.Hash = @splat(0xcc);
    const afp = archive.fingerprint_txid(arch.seed, &absent);
    const aslot = arch.heads[@as(u32, @truncate(afp)) & arch.bucket_mask];
    if (aslot != archive.none) {
        const old = arch.entries[aslot - 1].fingerprint;
        arch.entries[aslot - 1].fingerprint = afp;
        try testing.expectEqual(@as(?tx_lookup.RawTx, null), try arch.lookup_raw(cat, absent));
        arch.entries[aslot - 1].fingerprint = old;
    }
}

fn publish_mapped_blk(
    cat: *catalog.Catalog,
    backing: []u8,
    cursor: *u64,
    time: u32,
    txs: []const []const u8,
) !void {
    var blk_buf: [2048]u8 = undefined;
    const raw = try build_regtest_block(&blk_buf, cat.tip(), time, txs);
    @memcpy(backing[@intCast(cursor.*)..][0..raw.len], raw);
    const p = try block.Parsed.parse(raw, .regtest);
    try cat.reserve_mapped(&p, raw.len, cursor.*);
    cat.publish_mapped(&p, cursor.*, raw.len);
    cursor.* += raw.len + 173;
}

test "tx_archive: mapped u64 holes, NU8 v7, duplicates, 64-bit collision, divergent unwind" {
    var backing: [32 * 1024]u8 = @splat(0xaa);
    const genesis = block.genesis(.regtest);
    @memcpy(backing[64..][0..genesis.len], genesis);
    var cat_entries: [8]catalog.Entry = undefined;
    var cat = try catalog.Catalog.init_mapped(.regtest, &cat_entries, &backing, 64);

    var v7_buf: [512]u8 = undefined;
    const v7_raw = try build_v7_spend(
        &v7_buf,
        .{ .hash = @splat(0x11), .index = 0 },
        .{ .hash = @splat(0x22), .index = 1 },
    );
    const v7_ids = try tx_ids_of(v7_raw);
    const cb_v7 = @embedFile("../../testdata/v7/v7-vec-4.bin");

    var v5_a: [256]u8 = undefined;
    var v5_b: [256]u8 = undefined;
    var dup_in: [256]u8 = undefined;
    const dup_prev = tx.OutPoint{ .hash = @splat(0x77), .index = 0 };
    const v5_old = try build_v5_tx(&v5_a, dup_prev, 15_000, 0x51);
    const v5_new = try build_v5_tx(&v5_b, dup_prev, 15_000, 0x52);
    const in_raw = try build_v5_tx(&dup_in, .{ .hash = @splat(0x88), .index = 0 }, 9_000, 0x53);
    const old_ids = try tx_ids_of(v5_old);
    const new_ids = try tx_ids_of(v5_new);
    try testing.expectEqual(old_ids.txid, new_ids.txid);

    var cursor: u64 = cat.used + 256;
    var cb: [128]u8 = undefined;
    try publish_mapped_blk(&cat, &backing, &cursor, 6001, &.{ cb_v7, v7_raw });
    const c2 = try build_v1_coinbase(&cb, 2, 1);
    try publish_mapped_blk(&cat, &backing, &cursor, 6002, &.{ c2, v5_old });
    const c3 = try build_v1_coinbase(&cb, 3, 1);
    try publish_mapped_blk(&cat, &backing, &cursor, 6003, &.{ c3, in_raw, in_raw });
    const c4 = try build_v1_coinbase(&cb, 4, 1);
    try publish_mapped_blk(&cat, &backing, &cursor, 6004, &.{ c4, v5_new });

    var abuf: [2048]u8 = undefined;
    var arch = try init_bound(&abuf, .{ .buckets = 4, .entries = 32, .blocks = 8 }, 0x4242);
    try arch.rebuild_from_catalog(&cat);
    arch.check_invariants();

    const cb_v7_id = (try tx_ids_of(cb_v7)).txid;
    try testing.expectEqualSlices(u8, cb_v7, (try arch.lookup_raw(&cat, cb_v7_id)).?.bytes);
    const v7_got = (try arch.lookup_wtx_raw(&cat, v7_ids.txid, v7_ids.auth)).?;
    try testing.expectEqualSlices(u8, v7_raw, v7_got.bytes);
    const dup_hit = (try arch.lookup_raw(&cat, new_ids.txid)).?;
    try testing.expectEqual(@as(u32, 4), dup_hit.location.height);
    const w_old = (try arch.lookup_wtx_raw(&cat, old_ids.txid, old_ids.auth)).?;
    try testing.expectEqual(@as(u32, 2), w_old.location.height);
    const in_got = (try arch.lookup_raw(&cat, (try tx_ids_of(in_raw)).txid)).?;
    try testing.expectEqual(@as(u32, 2), in_got.location.tx_index);
    try check_fp_collisions(&arch, &cat, v7_ids.txid);

    // Divergent fork anchor at height 3 fails closed; unwind to ancestor 2 restores dup!
    cat.rewind(2);
    try publish_mapped_blk(&cat, &backing, &cursor, 6999, &.{try build_v1_coinbase(&cb, 99, 1)});
    try testing.expectError(error.CatalogMismatch, arch.unwind_to(&cat, 3));
    try arch.unwind_to(&cat, 2);
    try arch.append_from_catalog(&cat, 3);
    arch.check_invariants();
    const restored = (try arch.lookup_raw(&cat, old_ids.txid)).?;
    try testing.expectEqual(@as(u32, 2), restored.location.height);
    try testing.expectError(error.InvalidHeight, arch.unwind_to(&cat, 4));
}

fn verify_against_oracle(
    arch: *const Archive,
    cat: *const catalog.Catalog,
    pool_ids: []const digest.Ids,
    absent_id: c.Hash,
) !void {
    arch.check_invariants();
    try testing.expectEqual(cat.height, arch.tip_height().?);
    try testing.expectEqual(cat.tip(), arch.tip_hash().?);
    for (pool_ids) |ids| {
        const got = try arch.lookup_raw(cat, ids.txid);
        const exp = try oracle_lookup(cat, ids.txid, null);
        try testing.expectEqual(exp != null, got != null);
        if (got) |g| {
            try testing.expectEqual(exp.?.location.height, g.location.height);
            try testing.expectEqual(exp.?.location.tx_index, g.location.tx_index);
            try testing.expectEqualSlices(u8, exp.?.bytes, g.bytes);
        }
        const got_w = try arch.lookup_wtx_raw(cat, ids.txid, ids.auth);
        const exp_w = try oracle_lookup(cat, ids.txid, ids.auth);
        try testing.expectEqual(exp_w != null, got_w != null);
        if (got_w) |gw| {
            try testing.expectEqual(exp_w.?.location.height, gw.location.height);
            try testing.expectEqualSlices(u8, exp_w.?.bytes, gw.bytes);
        }
    }
    try testing.expectEqual(@as(?tx_lookup.RawTx, null), try arch.lookup_raw(cat, absent_id));
}

test "tx_archive: 200-step deterministic seeded oracle across forks, duplicates, and v7" {
    var cat_entries: [64]catalog.Entry = undefined;
    var cat_bytes: [256 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);

    const lim: archive.Limits = .{ .buckets = 8, .entries = 256, .blocks = 64 };
    var abuf: [8192]u8 = undefined;
    var arch = try init_bound(&abuf, lim, 0x9999);
    try arch.rebuild_from_catalog(&cat);

    var pool_bufs: [6][256]u8 = undefined;
    var pool_txs: [7][]const u8 = undefined;
    var pool_ids: [7]digest.Ids = undefined;
    for (0..6) |i| {
        const prev = tx.OutPoint{ .hash = @splat(@intCast(0x30 + (i / 2))), .index = 0 };
        const amt: u64 = 10_000 + @as(u64, i);
        pool_txs[i] = try build_v5_tx(&pool_bufs[i], prev, amt, @intCast(0x51 + i));
        pool_ids[i] = try tx_ids_of(pool_txs[i]);
    }
    var v7_buf: [512]u8 = undefined;
    pool_txs[6] = try build_v7_spend(
        &v7_buf,
        .{ .hash = @splat(0x41), .index = 0 },
        .{ .hash = @splat(0x42), .index = 1 },
    );
    pool_ids[6] = try tx_ids_of(pool_txs[6]);

    var rng = Random{ .state = 0x5eed_cafe_1234_5678 };
    var cb_buf: [128]u8 = undefined;
    var nonce_tag: u32 = 1;
    for (0..200) |step| {
        const action = rng.below(100);
        if (action < 62 and cat.height < 40 and arch.count() + 4 <= lim.entries) {
            nonce_tag += 1;
            const extra = rng.below(3);
            var list: [4][]const u8 = undefined;
            list[0] = try build_v1_coinbase(&cb_buf, nonce_tag, @intCast(step));
            for (0..extra) |j| list[1 + j] = pool_txs[rng.below(7)];
            try publish_regtest(&cat, 7000 + nonce_tag, list[0 .. 1 + extra]);
            if (step % 3 == 0) {
                const res = try arch.sync_from_catalog(&cat);
                try testing.expectEqual(archive.SyncOutcome.appended, res);
            } else {
                try arch.append_from_catalog(&cat, cat.height);
            }
        } else if (action < 88 and cat.height > 0) {
            cat.rewind(rng.below(cat.height));
            for (0..rng.below(3)) |_| {
                if (cat.height >= 40) break;
                nonce_tag += 1;
                const cb = try build_v1_coinbase(&cb_buf, nonce_tag, @intCast(step + 1000));
                try publish_regtest(&cat, 7000 + nonce_tag, &.{ cb, pool_txs[rng.below(7)] });
            }
            const out = try arch.sync_from_catalog(&cat);
            try testing.expect(out == .unwound_and_synced or out == .rebuilt);
        } else if (action < 95) {
            try arch.rebuild_from_catalog(&cat);
        } else {
            const res = try arch.sync_from_catalog(&cat);
            try testing.expectEqual(archive.SyncOutcome.up_to_date, res);
        }
        try verify_against_oracle(&arch, &cat, &pool_ids, @splat(0xee));
    }
    try testing.expect(arch.stats().unwinds > 0 and arch.stats().rebuilds > 0);
}
