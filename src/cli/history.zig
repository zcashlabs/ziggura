//! Validate an exact Mainnet history from ordinary dump files. The archive owns
//! the only copy of each raw block outside a bounded, private verification batch.
//! The caller supplies the target height and block hash, never a starting state.
const std = @import("std");
const p = std.posix;
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const stream = @import("../storage/root.zig").chain_stream;
const node = @import("../node/root.zig").host;
const state = @import("../state/root.zig");
const Replay = state.ledger.ArchiveReplay;
const Reservation = state.index.Reservation;
const print = @import("io.zig").print;
const session = @import("session.zig");
const invariants = @import("../node/root.zig").invariants;
const clock = @import("../daemon/root.zig").tcp;

const limits = node.production.index;
const bank_bytes = Reservation.size(limits);
const buffer_bytes: usize = 256 * 1024 * 1024;
const checkpoint_stride = @import("../consensus/root.zig").checkpoints.stride;
const reserve_flags: p.MAP = blk: {
    var flags: p.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(p.MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

comptime {
    assert(reserve_flags.TYPE == .PRIVATE and reserve_flags.ANONYMOUS);
    assert(bank_bytes % Reservation.alignment == 0);
    assert(buffer_bytes >= @as(usize, checkpoint_stride) * c.max_block);
    assert(Replay.limit % checkpoint_stride == 0);
    assert(Replay.limit * @as(u64, c.max_block) <= std.math.maxInt(u32));
}

const Batch = struct {
    decoder: stream.Decoder,
    data: []u8,
    blocks: [Replay.limit][]const u8 = undefined,
    count: u32 = 0,
    used: u32 = 0,
    height: u32,
    now: u64,
    elapsed: session.Elapsed,
    last_ms: u64 = 0,
    last_tx: u64 = 0,
    last_height: u32 = 0,
    transactions: u64 = 0,
    spent: u64 = 0,
    created: u64 = 0,
    fees: u64 = 0,

    fn init(data: []u8, height: u32, now: u64) !Batch {
        assert(data.len == buffer_bytes);
        assert(height > 0);
        var decoder: stream.Decoder = undefined;
        decoder.init(data[0..c.max_block]);
        return .{
            .decoder = decoder,
            .data = data,
            .height = height,
            .now = now,
            .elapsed = try session.Elapsed.start(),
        };
    }

    fn flush(self: *Batch, replay: *Replay) !void {
        if (self.count == 0) return;
        assert(self.count <= self.blocks.len and self.used <= self.data.len);
        const before = replay.verified;
        const results = replay.check(self.blocks[0..self.count], self.now) catch |err| {
            const at = replay.queue.failed;
            if (at) |tx| {
                std.debug.print("Authorization failed at height {d}, transaction {d}.\n", .{
                    tx.height, tx.position,
                });
            } else {
                std.debug.print("Ledger check failed in heights {d} through {d}.\n", .{
                    before + 1, before + self.count,
                });
            }
            return err;
        };
        for (results) |*result| {
            self.transactions += result.transactions;
            self.spent += result.spent;
            self.created += result.created;
            self.fees = try std.math.add(u64, self.fees, result.fees);
        }
        assert(replay.verified == before + self.count);
        assert(self.transactions >= replay.verified);
        if (replay.verified < self.height) self.progress(replay.verified);
        self.count = 0;
        self.used = 0;
    }

    /// Keep timing and scheduling details off the reproducible stdout receipt.
    fn progress(self: *Batch, verified: u32) void {
        assert(self.last_height < verified and verified <= self.height);
        assert(self.last_tx < self.transactions);
        const ms = self.elapsed.ms();
        const interval = ms - self.last_ms;
        if (verified < self.height and interval < 15_000) return;
        const seconds = @as(f64, @floatFromInt(@max(1, interval))) / 1_000;
        const blocks: f64 = @floatFromInt(verified - self.last_height);
        const txs: f64 = @floatFromInt(self.transactions - self.last_tx);
        std.debug.print(
            "Verified {d}/{d}, {d} transactions in {d} ms. " ++
                "Last {d} ms averaged {d:.2} blocks/s and {d:.2} tx/s.\n",
            .{
                verified,
                self.height,
                self.transactions,
                ms,
                interval,
                blocks / seconds,
                txs / seconds,
            },
        );
        self.last_ms = ms;
        self.last_height = verified;
        self.last_tx = self.transactions;
    }

    fn feed(self: *Batch, replay: *Replay, input: []const u8) !void {
        var rest = input;
        while (rest.len > 0) {
            if (replay.verified + self.count == self.height) return error.ExtraData;
            const consumed = try self.decoder.feed(rest);
            assert(consumed > 0 and consumed <= rest.len);
            rest = rest[consumed..];
            const raw = self.decoder.body() orelse continue;
            assert(self.count < self.blocks.len);
            assert(raw.ptr == self.data[self.used..].ptr);
            self.blocks[self.count] = raw;
            self.count += 1;
            self.used += @intCast(raw.len);
            const aligned_full = replay.fast_sync and self.count % checkpoint_stride == 0 and
                self.used >= buffer_bytes / 2;
            if (self.count == self.blocks.len or self.data.len - self.used < c.max_block or
                aligned_full)
            {
                try self.flush(replay);
            }
            self.decoder.release_into(self.data[self.used..][0..c.max_block]);
        }
    }

    fn read(self: *Batch, replay: *Replay, path: []const u8, buffer: []u8) !void {
        const file = try std.fs.cwd().openFile(path, .{});
        defer file.close();
        const info = try file.stat();
        if (info.kind != .file) return error.NotRegularFile;
        if (info.size == 0) return error.EmptyArchive;
        const remaining = self.height - replay.verified - self.count;
        if (info.size > @as(u64, remaining) * (4 + c.max_block)) return error.ExtraData;
        var left = info.size;
        while (left != 0) {
            const count = try file.read(buffer[0..@min(left, buffer.len)]);
            if (count == 0) return error.Truncated;
            assert(count <= left);
            try self.feed(replay, buffer[0..count]);
            left -= count;
        }
        try self.decoder.finish();
        if (try file.read(buffer[0..1]) != 0) return error.ArchiveChanged;
        assert(left == 0);
    }

    fn finish(self: *Batch, replay: *Replay, tip: c.Hash) !void {
        try self.decoder.finish();
        const report = self.decoder.report();
        if (report.records != self.height) return error.WrongHeight;
        try self.flush(replay);
        assert(self.height == replay.verified);
        const head = &replay.head;
        const chain = &head.chain;
        if (!std.mem.eql(u8, &chain.tip, &tip)) return error.TipMismatch;
        assert(chain.height == self.height and !replay.failed);
        const stats = try invariants.check_ledger(head, &replay.index);
        self.progress(replay.verified);
        try print(
            "Verified Mainnet genesis through {d} ({s}). Chain work {x}.\n" ++
                "{d} post-genesis transactions, {d} spent, {d} created, {d} zatoshis in fees.\n" ++
                "{d} framed bytes, SHA-256 {x}.\n" ++
                "Balances in zatoshis (transparent, Sprout, Sapling, Orchard, Ironwood, " ++
                "deferred) {any}. Reserve {any}.\n" ++
                "Note counts (Sprout, Sapling, Orchard, Ironwood) {d} {d} {d} {d}.\n" ++
                "Index {d} live entries, {d} transparent coins worth {d} zatoshis.\n" ++
                "Note roots in internal byte order (Sprout, Sapling, Orchard, Ironwood)\n" ++
                "{x}\n{x}\n{x}\n{x}\n",
            .{
                chain.height,             &c.display(chain.tip), chain.work,
                self.transactions,        self.spent,            self.created,
                self.fees,                report.bytes,          &report.sha256,
                head.balances,            head.reserve,          head.sprout_tree.size(),
                head.notes.s.size(),      head.notes.o.size(),   head.notes.i.size(),
                stats.live,               stats.coins,           stats.coin_sum,
                &head.sprout_tree.root(), &head.notes.roots[0],  &head.notes.roots[1],
                &head.notes.roots[2],
            },
        );
    }
};

pub fn run(
    allocator: std.mem.Allocator,
    args: *std.process.ArgIterator,
    workers: u32,
    fast_sync: bool,
) !void {
    if (workers < 1 or workers > Replay.max_workers) return error.InvalidWorkerCount;
    const target = args.next() orelse return error.MissingHeight;
    const height = try std.fmt.parseUnsigned(u32, target, 10);
    if (height == 0 or height >= node.production.blocks) return error.InvalidHeight;
    const tip = try c.parse_hash(args.next() orelse return error.MissingHash);
    var path = args.next() orelse return error.MissingPath;
    const now = try clock.seconds();
    const arena = try p.mmap(
        null,
        2 * bank_bytes + buffer_bytes,
        p.PROT.READ | p.PROT.WRITE,
        reserve_flags,
        -1,
        0,
    );
    defer p.munmap(arena);
    const active = Reservation.bind(limits, arena[0..bank_bytes]);
    const spare = Reservation.bind(limits, @alignCast(arena[bank_bytes..][0..bank_bytes]));
    const replay = try allocator.create(Replay);
    defer allocator.destroy(replay);
    const buffer = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(buffer);
    const source: ?std.Random = if (workers > 1) session.entropy else null;
    try replay.init_with_entropy(allocator, active, spare, workers, source);
    defer replay.deinit();
    replay.set_fast_sync(fast_sync);
    assert(replay.verified == 0);
    var batch = try Batch.init(arena[2 * bank_bytes ..], height, now);
    std.debug.print("Mainnet history to {d} with {d} verification workers{s}.\n", .{
        height, workers, if (fast_sync) " (checkpoint fast sync)" else "",
    });
    for (0..height) |_| {
        try batch.read(replay, path, buffer);
        path = args.next() orelse return batch.finish(replay, tip);
        assert(batch.decoder.acc.records > 0);
    }
    return error.ExtraData;
}
