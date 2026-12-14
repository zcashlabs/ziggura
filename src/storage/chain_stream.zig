//! Bounded streaming decoder and framing helpers for sequences of length-prefixed
//! raw Zcash block records (`[u32_le_len][raw_block_bytes]*`, as in
//! `src/testdata/regtest/regtest-nu8.bin`).
//!
//! Designed for offline bootstrap import/export without loading an entire chain file
//! into memory:
//!   - Zero heap allocation and zero file/OS IO.
//!   - Caller supplies a single reusable `*[codec.max_block]u8` scratch buffer (e.g.,
//!     `&node.memory.scratch`); never eagerly clears unused scratch bytes.
//!   - `feed(input)` consumes at most one framed record (`<= 4 + codec.max_block` bytes)
//!     per call, always fitting in `u32`, and stops at `.body_ready` so the caller can
//!     process `body()` and call `release()` before feeding subsequent bytes.
//!   - Streaming SHA-256 accumulator hashes the exact raw input stream bytes (all 4-byte
//!     little-endian prefixes and raw block bodies) so `report().sha256` equals the exact
//!     SHA-256 of the file bytes and agrees bit-for-bit between export and import.
//!
//! Provenance & licensing:
//!   - Original clean-room Zig implementation for `ziggura`.
//!   - `codec.max_block` (2,000,000 bytes) follows Zcash Protocol Specification §7.1
//!     (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).
//!   - SHA-256 follows FIPS 180-4 via Zig `std.crypto.hash.sha2.Sha256` (MIT).
//!   - Seeded property tests use `seed.zig` (SplitMix64, Steele et al. 2014, public domain)
//!     and runtime `fixtures/nu7.zref` via `reference.zig` in tests only.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const prefix_bytes: u32 = 4;
pub const min_block_bytes: u32 = 1;
pub const max_block_bytes: u32 = c.max_block;

pub const Error = error{
    ZeroLength,
    BodyTooLarge,
    BodyPending,
    Truncated,
    Failed,
    LengthOverflow,
};

pub const State = enum(u8) {
    reading_prefix,
    reading_body,
    body_ready,
    failed,
};

comptime {
    assert(prefix_bytes == 4);
    assert(min_block_bytes == 1);
    assert(max_block_bytes == 2_000_000);
    assert(prefix_bytes + max_block_bytes < std.math.maxInt(u32));
    assert(Sha256.digest_length == 32);
}

/// Encodes a 4-byte little-endian length prefix for a single raw block body.
/// Fails closed on zero-length or oversize (`> codec.max_block`) bodies.
pub fn prefix(size: usize) Error![prefix_bytes]u8 {
    if (size == 0) return error.ZeroLength;
    if (size > max_block_bytes) return error.BodyTooLarge;
    var out: [prefix_bytes]u8 = undefined;
    std.mem.writeInt(u32, &out, @intCast(size), .little);
    assert(std.mem.readInt(u32, &out, .little) == size);
    assert(size >= min_block_bytes and size <= max_block_bytes);
    return out;
}

/// Deterministic summary over exact raw framed stream bytes.
/// `sha256` is the exact SHA-256 digest of all `bytes` (prefixes + bodies).
pub const Report = struct {
    records: u64 = 0,
    body_bytes: u64 = 0,
    bytes: u64 = 0,
    sha256: [Sha256.digest_length]u8 = @splat(0),
};

/// Pure streaming SHA-256 accumulator over exact framed stream bytes.
/// Used internally by `Decoder` on import and directly usable by CLI export
/// so import and export reports match bit-for-bit.
pub const Accumulator = struct {
    hasher: Sha256 = Sha256.init(.{}),
    bytes: u64 = 0,
    body_bytes: u64 = 0,
    records: u64 = 0,

    pub fn init() Accumulator {
        const acc: Accumulator = .{};
        assert(acc.bytes == 0);
        assert(acc.records == 0);
        return acc;
    }

    /// Feeds raw stream bytes (prefixes and/or bodies) into the exact-file SHA-256.
    pub fn update_raw(self: *Accumulator, data: []const u8) Error!void {
        const len_u64: u64 = @intCast(data.len);
        const next = std.math.add(u64, self.bytes, len_u64) catch return error.LengthOverflow;
        self.hasher.update(data);
        self.bytes = next;
        assert(self.bytes >= len_u64);
        assert(self.body_bytes <= self.bytes);
    }

    /// Records completion of one decoded body of `len` bytes whose raw bytes were
    /// already fed via `update_raw`.
    fn note_record(self: *Accumulator, len: u32) Error!void {
        assert(len >= min_block_bytes and len <= max_block_bytes);
        const next_body = std.math.add(u64, self.body_bytes, len) catch
            return error.LengthOverflow;
        const next_records = std.math.add(u64, self.records, 1) catch
            return error.LengthOverflow;
        self.body_bytes = next_body;
        self.records = next_records;
        assert(self.body_bytes <= self.bytes);
    }

    /// Validates `raw_body`, hashes `prefix(raw_body.len) || raw_body` into the exact-file
    /// SHA-256 accumulator, updates counters, and returns the 4-byte prefix to write.
    pub fn export_record(self: *Accumulator, raw_body: []const u8) Error![prefix_bytes]u8 {
        const hdr = try prefix(raw_body.len);
        const body_u64: u64 = @intCast(raw_body.len);
        const total_add = @as(u64, prefix_bytes) + body_u64;
        const next_bytes = std.math.add(u64, self.bytes, total_add) catch
            return error.LengthOverflow;
        const next_body = std.math.add(u64, self.body_bytes, body_u64) catch
            return error.LengthOverflow;
        const next_records = std.math.add(u64, self.records, 1) catch
            return error.LengthOverflow;
        self.hasher.update(&hdr);
        self.hasher.update(raw_body);
        self.bytes = next_bytes;
        self.body_bytes = next_body;
        self.records = next_records;
        assert(self.bytes == self.body_bytes + self.records * prefix_bytes);
        assert(self.records >= 1);
        return hdr;
    }

    /// Returns a non-destructive snapshot of the exact-file SHA-256 and counters.
    pub fn report(self: *const Accumulator) Report {
        assert(self.body_bytes <= self.bytes);
        var copy = self.hasher;
        var digest: [Sha256.digest_length]u8 = undefined;
        copy.final(&digest);
        assert(digest.len == 32);
        return .{
            .records = self.records,
            .body_bytes = self.body_bytes,
            .bytes = self.bytes,
            .sha256 = digest,
        };
    }
};

/// Bounded streaming decoder for `[u32_le_len][raw_block_bytes]*` chain files.
/// Reuses caller's `*[codec.max_block]u8` scratch buffer with zero heap allocation.
pub const Decoder = struct {
    scratch: *[max_block_bytes]u8 = undefined,
    state: State = .failed,
    prefix_buf: [prefix_bytes]u8 = @splat(0),
    prefix_pos: u8 = 0,
    body_len: u32 = 0,
    body_pos: u32 = 0,
    acc: Accumulator = .{},

    /// Initializes the decoder with caller-owned scratch memory without touching `scratch`.
    pub fn init(self: *Decoder, scratch: *[max_block_bytes]u8) void {
        self.* = .{
            .scratch = scratch,
            .state = .reading_prefix,
            .prefix_buf = @splat(0),
            .prefix_pos = 0,
            .body_len = 0,
            .body_pos = 0,
            .acc = Accumulator.init(),
        };
        assert(self.state == .reading_prefix);
        assert(self.body() == null);
    }

    /// Feeds arbitrary chunk `input`, consuming at most one complete framed record
    /// (`<= 4 + codec.max_block` bytes) and returning exact bytes consumed.
    /// When a record completes, `body()` becomes non-null and caller must call `release()`
    /// before calling `feed()` again.
    pub fn feed(self: *Decoder, input: []const u8) Error!u32 {
        switch (self.state) {
            .failed => return error.Failed,
            .body_ready => return error.BodyPending,
            .reading_prefix, .reading_body => {},
        }
        var consumed: u32 = 0;
        var rest = input;

        if (self.state == .reading_prefix and rest.len > 0) {
            const take_u32 = try self.feed_prefix(rest);
            consumed += take_u32;
            rest = rest[take_u32..];
        }
        if (self.state == .reading_body and rest.len > 0) {
            const take_u32 = try self.feed_body(rest);
            consumed += take_u32;
        }

        assert(consumed <= prefix_bytes + max_block_bytes);
        assert(consumed <= input.len);
        return consumed;
    }

    /// Returns the borrowed completed block body slice in `scratch`, or `null` if incomplete.
    pub fn body(self: *const Decoder) ?[]const u8 {
        assert(self.prefix_pos <= prefix_bytes);
        assert(self.body_pos <= self.body_len);
        if (self.state != .body_ready) return null;
        assert(self.body_len >= min_block_bytes and self.body_len <= max_block_bytes);
        assert(self.body_pos == self.body_len);
        return self.scratch[0..self.body_len];
    }

    /// Releases the completed block body so `feed()` can resume decoding the next record.
    pub fn release(self: *Decoder) void {
        assert(self.state == .body_ready);
        assert(self.body_len >= min_block_bytes and self.body_len <= max_block_bytes);
        assert(self.body_pos == self.body_len);
        self.state = .reading_prefix;
        self.prefix_pos = 0;
        self.body_len = 0;
        self.body_pos = 0;
    }

    /// Retain the completed record while decoding the next one into a new region.
    /// The caller can reuse earlier regions after all their consumers have finished.
    pub fn release_into(self: *Decoder, scratch: *[max_block_bytes]u8) void {
        assert(self.state == .body_ready);
        self.release();
        self.scratch = scratch;
        assert(self.state == .reading_prefix);
    }

    /// Verifies clean EOF on an exact record boundary (no pending body, no partial prefix
    /// or truncated body, and no prior framing failure).
    pub fn finish(self: *const Decoder) Error!void {
        switch (self.state) {
            .failed => return error.Failed,
            .body_ready => return error.BodyPending,
            .reading_body => return error.Truncated,
            .reading_prefix => {
                if (self.prefix_pos != 0) return error.Truncated;
            },
        }
        assert(self.prefix_pos == 0);
        assert(self.acc.bytes == self.acc.body_bytes + self.acc.records * prefix_bytes);
    }

    /// Returns a non-destructive exact-file SHA-256 and byte/record summary.
    pub fn report(self: *const Decoder) Report {
        assert(self.acc.body_bytes <= self.acc.bytes);
        const out = self.acc.report();
        assert(out.bytes == self.acc.bytes);
        return out;
    }

    fn feed_prefix(self: *Decoder, input: []const u8) Error!u32 {
        assert(self.state == .reading_prefix);
        assert(self.prefix_pos < prefix_bytes);
        const need: usize = prefix_bytes - self.prefix_pos;
        const take: usize = @min(input.len, need);
        const chunk = input[0..take];
        self.acc.update_raw(chunk) catch |err| {
            self.state = .failed;
            return err;
        };
        @memcpy(self.prefix_buf[self.prefix_pos..][0..take], chunk);
        self.prefix_pos += @intCast(take);
        if (self.prefix_pos < prefix_bytes) {
            assert(take == input.len);
            return @intCast(take);
        }

        const len = std.mem.readInt(u32, &self.prefix_buf, .little);
        if (len == 0) {
            self.state = .failed;
            return error.ZeroLength;
        }
        if (len > max_block_bytes) {
            self.state = .failed;
            return error.BodyTooLarge;
        }
        self.body_len = len;
        self.body_pos = 0;
        self.state = .reading_body;
        assert(self.body_len >= min_block_bytes and self.body_len <= max_block_bytes);
        return @intCast(take);
    }

    fn feed_body(self: *Decoder, input: []const u8) Error!u32 {
        assert(self.state == .reading_body);
        assert(self.body_pos < self.body_len);
        const need: usize = self.body_len - self.body_pos;
        const take: usize = @min(input.len, need);
        const chunk = input[0..take];
        self.acc.update_raw(chunk) catch |err| {
            self.state = .failed;
            return err;
        };
        @memcpy(self.scratch[self.body_pos..][0..take], chunk);
        self.body_pos += @intCast(take);
        if (self.body_pos == self.body_len) {
            self.acc.note_record(self.body_len) catch |err| {
                self.state = .failed;
                return err;
            };
            self.state = .body_ready;
        }
        assert(self.body_pos <= self.body_len);
        return @intCast(take);
    }
};

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const block = @import("../consensus/root.zig").block;
const rules = @import("../chain/root.zig").rules;
const tx = @import("../chain/root.zig").transaction;
const reference = @import("../testing/root.zig").reference;
const seed_mod = @import("../common/root.zig").seed;

fn sha256_direct(data: []const u8) [32]u8 {
    assert(data.len <= std.math.maxInt(usize));
    var out: [32]u8 = undefined;
    Sha256.hash(data, &out, .{});
    assert(out.len == 32);
    return out;
}

fn stream_regtest_nu8_with_chunk(
    scratch: *[max_block_bytes]u8,
    stream: []const u8,
    chunk_size: usize,
    insert_empty_feeds: bool,
) !struct { report: Report, tip: c.Hash, txs: u32 } {
    assert(chunk_size >= 1);
    assert(stream.len > 0);
    var dec: Decoder = undefined;
    dec.init(scratch);

    var parent = (try block.Parsed.parse(block.genesis(.regtest), .regtest)).header.hash;
    var count: u32 = 0;
    var tx_count: u32 = 0;
    var pos: usize = 0;
    while (pos < stream.len) {
        if (insert_empty_feeds) {
            try testing.expectEqual(@as(u32, 0), try dec.feed(&.{}));
        }
        const end = @min(pos + chunk_size, stream.len);
        var chunk = stream[pos..end];
        pos = end;
        while (chunk.len > 0) {
            const used = try dec.feed(chunk);
            try testing.expect(used > 0 and used <= chunk.len);
            chunk = chunk[used..];
            if (dec.body()) |raw| {
                try testing.expectEqual(@intFromPtr(scratch), @intFromPtr(raw.ptr));
                const parsed = try block.Parsed.parse(raw, .regtest);
                try testing.expectEqualSlices(u8, &parent, &parsed.header.parent);
                const height = count + 1;
                const active: rules.Epoch = if (height < 25) .nu7 else .nu8;
                const rep = try parsed.inspect_active(
                    .{ .network = .regtest, .height = height },
                    active,
                );
                try testing.expect(rep.outputs >= 1);
                tx_count += parsed.count;
                parent = parsed.header.hash;
                count += 1;
                dec.release();
                try testing.expect(dec.body() == null);
            }
        }
    }
    try dec.finish();
    try testing.expectEqual(@as(u32, 33), count);
    return .{ .report = dec.report(), .tip = parent, .txs = tx_count };
}

test "chain_stream: regtest-nu8.bin across all chunk splits, exact SHA-256, and round-trip" {
    const alloc = testing.allocator;
    const scratch = try alloc.create([max_block_bytes]u8);
    defer alloc.destroy(scratch);

    const stream = @embedFile("../testdata/regtest/regtest-nu8.bin");
    const want_sha = sha256_direct(stream);
    const want_tip = "4729e6a1f09ef83440c9d74dbbd750191d8bbd3cd443267e7c1c7aa061ce4f0a";

    const splits = [_]usize{ 1, 2, 3, 4, 5, 7, 13, 64, 319, 322, 326, 1024, 4096, stream.len };
    for (splits, 0..) |chunk_size, idx| {
        const res = try stream_regtest_nu8_with_chunk(scratch, stream, chunk_size, (idx & 1) == 0);
        try testing.expectEqualStrings(want_tip, &c.display(res.tip));
        try testing.expectEqual(@as(u64, 33), res.report.records);
        try testing.expectEqual(@as(u64, stream.len), res.report.bytes);
        try testing.expectEqual(@as(u64, stream.len - 33 * prefix_bytes), res.report.body_bytes);
        try testing.expectEqualSlices(u8, &want_sha, &res.report.sha256);
        try testing.expect(res.txs >= 33);
    }

    // Export round-trip: decode regtest-nu8.bin and re-encode via Accumulator.export_record.
    const reencoded = try alloc.alloc(u8, stream.len);
    defer alloc.free(reencoded);
    var dec: Decoder = undefined;
    dec.init(scratch);
    var exp = Accumulator.init();
    var out_pos: usize = 0;
    var rest: []const u8 = stream;
    while (rest.len > 0) {
        const used = try dec.feed(rest);
        rest = rest[used..];
        if (dec.body()) |raw| {
            const hdr = try exp.export_record(raw);
            @memcpy(reencoded[out_pos..][0..prefix_bytes], &hdr);
            out_pos += prefix_bytes;
            @memcpy(reencoded[out_pos..][0..raw.len], raw);
            out_pos += raw.len;
            dec.release();
        }
    }
    try dec.finish();
    try testing.expectEqual(stream.len, out_pos);
    try testing.expectEqualSlices(u8, stream, reencoded);
    try testing.expectEqual(dec.report(), exp.report());
}

test "chain_stream: real NU7 blocks/txs from fixtures/nu7.zref repeated round-trip" {
    const alloc = testing.allocator;
    const scratch = try alloc.create([max_block_bytes]u8);
    defer alloc.destroy(scratch);
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    var reader = try reference.Reader.init(zref);
    const sample_count: usize = 20;
    var hashes: [sample_count]c.Hash = undefined;
    var total_bytes: usize = 0;
    var records: [sample_count]reference.Record = undefined;
    for (0..sample_count) |i| {
        records[i] = try reader.next();
        hashes[i] = records[i].hash;
        total_bytes += prefix_bytes + records[i].bytes.len;
    }

    // Pass 1: Export real NU7 mainnet blocks into framed stream.
    const buf_a = try alloc.alloc(u8, total_bytes);
    defer alloc.free(buf_a);
    var exp_a = Accumulator.init();
    var pos_a: usize = 0;
    for (records) |rec| {
        const hdr = try exp_a.export_record(rec.bytes);
        @memcpy(buf_a[pos_a..][0..prefix_bytes], &hdr);
        pos_a += prefix_bytes;
        @memcpy(buf_a[pos_a..][0..rec.bytes.len], rec.bytes);
        pos_a += rec.bytes.len;
    }
    try testing.expectEqual(total_bytes, pos_a);
    const rep_a = exp_a.report();
    try testing.expectEqualSlices(u8, &sha256_direct(buf_a), &rep_a.sha256);

    // Pass 2: Stream-decode with odd chunk size, validate blocks & txs, re-export to buf_b.
    const buf_b = try alloc.alloc(u8, total_bytes);
    defer alloc.free(buf_b);
    var dec: Decoder = undefined;
    dec.init(scratch);
    var exp_b = Accumulator.init();
    var pos_b: usize = 0;
    var seen: usize = 0;
    var decoded_txs: u32 = 0;
    var in_pos: usize = 0;
    while (in_pos < buf_a.len) {
        const end = @min(in_pos + 113, buf_a.len);
        var chunk = buf_a[in_pos..end];
        in_pos = end;
        while (chunk.len > 0) {
            const used = try dec.feed(chunk);
            chunk = chunk[used..];
            if (dec.body()) |raw| {
                const parsed = try block.Parsed.parse(raw, .mainnet);
                try testing.expectEqualSlices(u8, &hashes[seen], &parsed.header.hash);
                var tr = try c.Reader.init(parsed.transactions);
                for (0..parsed.count) |_| {
                    const parsed_tx = try tx.Tx.read(&tr);
                    try testing.expect(parsed_tx.raw.len > 0);
                    decoded_txs += 1;
                }
                const hdr = try exp_b.export_record(raw);
                @memcpy(buf_b[pos_b..][0..prefix_bytes], &hdr);
                pos_b += prefix_bytes;
                @memcpy(buf_b[pos_b..][0..raw.len], raw);
                pos_b += raw.len;
                seen += 1;
                dec.release();
            }
        }
    }
    try dec.finish();
    try testing.expectEqual(sample_count, seen);
    try testing.expect(decoded_txs >= sample_count);
    try testing.expectEqualSlices(u8, buf_a, buf_b);
    try testing.expectEqual(rep_a, dec.report());
    try testing.expectEqual(rep_a, exp_b.report());
}

test "chain_stream: empty stream, prefix bounds, max_block boundary, and zero eager touch" {
    const alloc = testing.allocator;
    const scratch = try alloc.create([max_block_bytes]u8);
    defer alloc.destroy(scratch);
    @memset(scratch, 0xaa);

    // Prefix known answers and limits.
    try testing.expectError(error.ZeroLength, prefix(0));
    try testing.expectError(error.BodyTooLarge, prefix(max_block_bytes + 1));
    try testing.expectError(error.BodyTooLarge, prefix(std.math.maxInt(usize)));
    try testing.expectEqual([4]u8{ 1, 0, 0, 0 }, try prefix(1));
    try testing.expectEqual([4]u8{ 0x80, 0x84, 0x1e, 0x00 }, try prefix(max_block_bytes));

    // Empty 0-byte stream: FIPS 180-4 SHA-256("") known answer, scratch untouched.
    var dec: Decoder = undefined;
    dec.init(scratch);
    try testing.expectEqual(@as(u8, 0xaa), scratch[0]);
    try testing.expectEqual(@as(u8, 0xaa), scratch[max_block_bytes - 1]);
    try testing.expectEqual(@as(u32, 0), try dec.feed(&.{}));
    try dec.finish();
    const empty_rep = dec.report();
    try testing.expectEqual(@as(u64, 0), empty_rep.records);
    try testing.expectEqual(@as(u64, 0), empty_rep.bytes);
    try testing.expectEqual(@as(u64, 0), empty_rep.body_bytes);
    const sha_empty = [_]u8{
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    try testing.expectEqualSlices(u8, &sha_empty, &empty_rep.sha256);

    // Small 1-byte body does not touch scratch[1..].
    const tiny_rec = [5]u8{ 1, 0, 0, 0, 0x5a };
    try testing.expectEqual(@as(u32, 5), try dec.feed(&tiny_rec));
    try testing.expectEqualSlices(u8, &.{0x5a}, dec.body().?);
    try testing.expectEqual(@as(u8, 0xaa), scratch[1]);
    try testing.expectEqual(@as(u8, 0xaa), scratch[max_block_bytes - 1]);
    dec.release();
    try dec.finish();

    // Exact codec.max_block (2,000,000 byte) record streamed in mixed chunks.
    const big = try alloc.alloc(u8, prefix_bytes + max_block_bytes);
    defer alloc.free(big);
    @memcpy(big[0..prefix_bytes], &(try prefix(max_block_bytes)));
    for (0..max_block_bytes) |i| big[prefix_bytes + i] = @truncate(i *% 31 +% 7);
    const want_big_sha = sha256_direct(big);

    dec.init(scratch);
    const cuts = [_]usize{ 1, 3, 17, 65_536, 500_000, big.len };
    var p: usize = 0;
    for (cuts) |end| {
        const used = try dec.feed(big[p..end]);
        try testing.expectEqual(@as(u32, @intCast(end - p)), used);
        p = end;
    }
    const got_big = dec.body().?;
    try testing.expectEqual(@as(usize, max_block_bytes), got_big.len);
    try testing.expectEqualSlices(u8, big[prefix_bytes..], got_big);
    dec.release();
    try dec.finish();
    const big_rep = dec.report();
    try testing.expectEqual(@as(u64, 1), big_rep.records);
    try testing.expectEqual(@as(u64, max_block_bytes), big_rep.body_bytes);
    try testing.expectEqual(@as(u64, big.len), big_rep.bytes);
    try testing.expectEqualSlices(u8, &want_big_sha, &big_rep.sha256);
}

test "chain_stream: negative cases (zero-length, oversize, garbage tail, early EOF, pending)" {
    const alloc = testing.allocator;
    const scratch = try alloc.create([max_block_bytes]u8);
    defer alloc.destroy(scratch);

    var dec: Decoder = undefined;

    // 1. Zero-length record at start (all-at-once and byte-by-byte) poisons decoder.
    const zero_rec = [4]u8{ 0, 0, 0, 0 };
    dec.init(scratch);
    try testing.expectError(error.ZeroLength, dec.feed(&zero_rec));
    try testing.expect(dec.body() == null);
    try testing.expectError(error.Failed, dec.feed(&.{1}));
    try testing.expectError(error.Failed, dec.finish());

    dec.init(scratch);
    try testing.expectEqual(@as(u32, 2), try dec.feed(zero_rec[0..2]));
    try testing.expectError(error.ZeroLength, dec.feed(zero_rec[2..4]));
    try testing.expectError(error.Failed, dec.finish());

    // 2. Oversize record (max_block + 1 and u32 max) poisons decoder.
    var over_one: [4]u8 = undefined;
    std.mem.writeInt(u32, &over_one, max_block_bytes + 1, .little);
    dec.init(scratch);
    try testing.expectEqual(@as(u32, 3), try dec.feed(over_one[0..3]));
    try testing.expectError(error.BodyTooLarge, dec.feed(over_one[3..4]));
    try testing.expectError(error.Failed, dec.feed(&.{1}));

    const over_max = [4]u8{ 0xff, 0xff, 0xff, 0xff };
    dec.init(scratch);
    try testing.expectError(error.BodyTooLarge, dec.feed(&over_max));

    // 3. Early EOF during prefix (1..3 bytes) and during body (0..len-1 bytes).
    const valid = [9]u8{ 5, 0, 0, 0, 'h', 'e', 'l', 'l', 'o' };
    for (1..valid.len) |cut| {
        dec.init(scratch);
        try testing.expectEqual(@as(u32, @intCast(cut)), try dec.feed(valid[0..cut]));
        try testing.expect(dec.body() == null);
        try testing.expectError(error.Truncated, dec.finish());
    }

    // 4. Garbage tail (1..3 bytes after valid record) fails finish with Truncated.
    for (1..4) |tail_len| {
        var with_tail: [12]u8 = undefined;
        @memcpy(with_tail[0..9], &valid);
        @memset(with_tail[9 .. 9 + tail_len], 0xde);
        dec.init(scratch);
        try testing.expectEqual(@as(u32, 9), try dec.feed(with_tail[0 .. 9 + tail_len]));
        try testing.expectEqualStrings("hello", dec.body().?);
        dec.release();
        try testing.expectEqual(
            @as(u32, @intCast(tail_len)),
            try dec.feed(with_tail[9 .. 9 + tail_len]),
        );
        try testing.expectError(error.Truncated, dec.finish());
    }

    // 5. Pending body rejects feed/finish cleanly without corrupting body().
    dec.init(scratch);
    try testing.expectEqual(@as(u32, 9), try dec.feed(&valid));
    try testing.expectError(error.BodyPending, dec.feed(&.{}));
    try testing.expectError(error.BodyPending, dec.feed(&.{ 1, 0, 0, 0, 9 }));
    try testing.expectError(error.BodyPending, dec.finish());
    try testing.expectEqualStrings("hello", dec.body().?);
    dec.release();
    try dec.finish();

    // 6. u64 byte counter overflow fails closed and poisons decoder.
    dec.init(scratch);
    dec.acc.bytes = std.math.maxInt(u64) - 2;
    try testing.expectError(error.LengthOverflow, dec.feed(&valid));
    try testing.expectError(error.Failed, dec.finish());
}

fn verify_mid_record_truncation(
    scratch: *[max_block_bytes]u8,
    framed: []const u8,
    rec_start: usize,
    rec_len: u32,
    rng: *seed_mod.Random,
) !void {
    assert(rec_start >= prefix_bytes);
    assert(rec_start + rec_len <= framed.len);
    const span: u32 = prefix_bytes + rec_len - 1;
    const mid_cut = rec_start - prefix_bytes + 1 + rng.below(span);
    var dec: Decoder = undefined;
    dec.init(scratch);
    var rest = framed[0..mid_cut];
    while (rest.len > 0) {
        const used = try dec.feed(rest);
        rest = rest[used..];
        if (dec.body() != null) dec.release();
    }
    try testing.expectError(error.Truncated, dec.finish());

    // Appending 1..3 random garbage tail bytes after a valid stream must fail finish().
    var tail: [3]u8 = undefined;
    rng.fill(&tail);
    const tail_len: usize = 1 + rng.below(3);
    dec.init(scratch);
    var full = framed;
    while (full.len > 0) {
        const used = try dec.feed(full);
        full = full[used..];
        if (dec.body() != null) dec.release();
    }
    try testing.expectEqual(@as(u32, @intCast(tail_len)), try dec.feed(tail[0..tail_len]));
    try testing.expectError(error.Truncated, dec.finish());
}

fn verify_seeded_stream(
    scratch: *[max_block_bytes]u8,
    stream_buf: []u8,
    seed: u64,
) !void {
    assert(stream_buf.len >= 64 * 1024);
    var rng: seed_mod.Random = .{ .state = seed };
    const rec_count: usize = 1 + rng.below(18);
    var rec_starts: [18]usize = undefined;
    var rec_lens: [18]u32 = undefined;

    var exp = Accumulator.init();
    var write_pos: usize = 0;
    for (0..rec_count) |i| {
        const len: u32 = switch (rng.below(4)) {
            0 => 1 + rng.below(5),
            1 => 16 + rng.below(128),
            else => 200 + rng.below(1500),
        };
        const hdr = try prefix(len);
        @memcpy(stream_buf[write_pos..][0..prefix_bytes], &hdr);
        write_pos += prefix_bytes;
        rec_starts[i] = write_pos;
        rec_lens[i] = len;
        rng.fill(stream_buf[write_pos..][0..len]);
        _ = try exp.export_record(stream_buf[write_pos..][0..len]);
        write_pos += len;
    }
    const framed = stream_buf[0..write_pos];
    const want_rep = exp.report();
    try testing.expectEqualSlices(u8, &sha256_direct(framed), &want_rep.sha256);

    var dec: Decoder = undefined;
    dec.init(scratch);
    var seen: usize = 0;
    var pos: usize = 0;
    while (pos < framed.len) {
        const step: usize = switch (rng.below(5)) {
            0 => 0,
            1 => 1,
            2 => 2 + rng.below(4),
            else => 8 + rng.below(600),
        };
        const end = @min(pos + step, framed.len);
        var chunk = framed[pos..end];
        pos = end;
        if (chunk.len == 0) {
            try testing.expectEqual(@as(u32, 0), try dec.feed(chunk));
            continue;
        }
        while (chunk.len > 0) {
            const used = try dec.feed(chunk);
            try testing.expect(used > 0 and used <= chunk.len);
            chunk = chunk[used..];
            if (dec.body()) |raw| {
                const want_body = stream_buf[rec_starts[seen]..][0..rec_lens[seen]];
                try testing.expectEqualSlices(u8, want_body, raw);
                seen += 1;
                dec.release();
            }
        }
    }
    try dec.finish();
    try testing.expectEqual(rec_count, seen);
    try testing.expectEqual(want_rep, dec.report());

    const cut_rec = rng.below(@intCast(rec_count));
    try verify_mid_record_truncation(scratch, framed, rec_starts[cut_rec], rec_lens[cut_rec], &rng);
    assert(write_pos <= stream_buf.len);
}

test "chain_stream: deterministic seeded property tests across variable splits and truncations" {
    const alloc = testing.allocator;
    const scratch = try alloc.create([max_block_bytes]u8);
    defer alloc.destroy(scratch);
    const stream_buf = try alloc.alloc(u8, 64 * 1024);
    defer alloc.free(stream_buf);

    for (1..25) |s| {
        try verify_seeded_stream(scratch, stream_buf, 0x5a4b_5253_0000_0000 + @as(u64, s));
    }
}
