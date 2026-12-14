//! Multi-stream simulation with loss, reordering and duplication.
const std = @import("std");
const assert = std.debug.assert;
const mux = @import("root.zig");
const fixtures = @import("testing.zig");
const TestEndpoint = fixtures.TestEndpoint;
const default_cfg = fixtures.default_cfg;
const testing = std.testing;
const Error = mux.Error;

const ChaosPacket = struct {
    from_client: bool = true,
    pn: u64 = 0,
    len: u32 = 0,
    lost_declared: bool = false,
    dup_delivered: bool = false,
    data: [192]u8 = undefined,
};

const ChaosNet = struct {
    queue: [64]ChaosPacket = undefined,
    count: u32 = 0,
    dropped: u32 = 0,
    duplicated: u32 = 0,
    spurious: u32 = 0,
    delivered: u32 = 0,

    fn push(self: *ChaosNet, from_client: bool, pn: u64, payload: []const u8) bool {
        assert(payload.len > 0 and payload.len <= 192);
        assert(self.count <= self.queue.len);
        if (self.count == self.queue.len) return false;
        var pkt: ChaosPacket = .{
            .from_client = from_client,
            .pn = pn,
            .len = @intCast(payload.len),
        };
        @memcpy(pkt.data[0..payload.len], payload);
        self.queue[self.count] = pkt;
        self.count += 1;
        return true;
    }

    fn remove(self: *ChaosNet, idx: u32) void {
        assert(idx < self.count);
        self.count -= 1;
        self.queue[idx] = self.queue[self.count];
        assert(self.count <= self.queue.len);
    }

    fn step_one(self: *ChaosNet, rng: std.Random, cli: anytype, srv: anytype) Error!void {
        assert(self.count <= self.queue.len);
        if (self.count == 0) return;
        const idx = rng.uintLessThan(u32, self.count);
        const pkt = &self.queue[idx];
        const sender = if (pkt.from_client) &cli.mux else &srv.mux;
        const receiver = if (pkt.from_client) srv else cli;
        const roll = rng.uintLessThan(u8, 100);

        if (roll < 22 and !pkt.dup_delivered) {
            sender.on_packet_lost(pkt.pn);
            self.dropped += 1;
            self.remove(idx);
        } else if (roll < 36 and !pkt.lost_declared and !pkt.dup_delivered) {
            // Spurious loss: declare lost now, deliver & ACK later!
            sender.on_packet_lost(pkt.pn);
            pkt.lost_declared = true;
            self.spurious += 1;
        } else if (roll < 56 and !pkt.dup_delivered) {
            _ = try receiver.deliver_payload(pkt.data[0..pkt.len]);
            sender.on_packet_acked(pkt.pn);
            pkt.dup_delivered = true;
            self.duplicated += 1;
            self.delivered += 1;
        } else {
            _ = try receiver.deliver_payload(pkt.data[0..pkt.len]);
            sender.on_packet_acked(pkt.pn);
            self.delivered += 1;
            self.remove(idx);
        }
        assert(self.count <= self.queue.len);
    }
};

const HalfSpec = fixtures.HalfSpec;

fn drive_chaos_specs(
    specs: []HalfSpec,
    cli: anytype,
    srv: anytype,
    net: *ChaosNet,
    rng: std.Random,
) Error!void {
    assert(specs.len >= 1);
    var pkt_buf: [192]u8 = undefined;
    var tick: u32 = 0;
    while (tick < 4_000) : (tick += 1) {
        for (specs) |*sp| {
            const tx_m = if (sp.from_client) &cli.mux else &srv.mux;
            const rx_m = if (sp.from_client) &srv.mux else &cli.mux;
            try fixtures.pump_half_write(sp, tx_m, rng);
            try fixtures.pump_half_read(sp, rx_m, rng);
        }
        const mtu_c = 28 + rng.uintLessThan(u32, 120);
        if (net.count < 56 and cli.mux.has_pending_frames()) {
            const b = try cli.build_packet(pkt_buf[0..mtu_c]);
            if (b.frames > 0) _ = net.push(true, b.pn, pkt_buf[0..b.len]);
        }
        const mtu_s = 28 + rng.uintLessThan(u32, 120);
        if (net.count < 56 and srv.mux.has_pending_frames()) {
            const b = try srv.build_packet(pkt_buf[0..mtu_s]);
            if (b.frames > 0) _ = net.push(false, b.pn, pkt_buf[0..b.len]);
        }
        try net.step_one(rng, cli, srv);
        _ = cli.mux.reap_closed();
        _ = srv.mux.reap_closed();

        var all_done = true;
        for (specs) |*sp| {
            if (!sp.is_done()) all_done = false;
        }
        if (all_done and net.count == 0 and !cli.mux.has_pending_frames() and
            !srv.mux.has_pending_frames())
        {
            break;
        }
    }
    for (specs) |*sp| {
        assert(sp.is_done());
        if (sp.reset_at == null and sp.stop_at == null) {
            assert(std.mem.eql(u8, sp.src[0..sp.payload_len], sp.dst[0..sp.payload_len]));
        }
    }
}

fn run_chaos_seed(seed: u64) Error!void {
    assert(seed != 0);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var cli: TestEndpoint(6, 96, 16, 128) = .{};
    var srv: TestEndpoint(6, 96, 16, 128) = .{};
    try cli.init_with(default_cfg(.client, 96, 16, 144, 80, 3));
    try srv.init_with(default_cfg(.server, 96, 16, 144, 80, 3));

    var specs = try fixtures.init_chaos_specs(&cli.mux, &srv.mux, rng);
    var net: ChaosNet = .{};
    try drive_chaos_specs(&specs, &cli, &srv, &net, rng);
    assert(net.dropped > 0 and net.duplicated > 0 and net.spurious > 0);
    assert(cli.mux.active_stream_count() == 0 and srv.mux.active_stream_count() == 0);

    // Wave 2: open follow-up bidi stream after slot reclamation & MAX_STREAMS credit renewal.
    const next_id = try cli.mux.open_stream(.bidi);
    assert(next_id == 4);
    var wave2 = [2]HalfSpec{
        .{ .stream_id = next_id, .from_client = true, .payload_len = 180 },
        .{ .stream_id = next_id, .from_client = false, .payload_len = 160 },
    };
    for (&wave2) |*sp| sp.fill(rng);
    try drive_chaos_specs(&wave2, &cli, &srv, &net, rng);
    assert(cli.mux.active_stream_count() == 0 and srv.mux.active_stream_count() == 0);
}

test "deterministic seeded loopback chaos model across 8 seeds (loss, dup, reorder, resets)" {
    var s: u64 = 0x9000_0001;
    while (s <= 0x9000_0008) : (s += 1) {
        try run_chaos_seed(s);
    }
}

test "runtime fixtures/nu7.zref real Zcash Mainnet txs multiplexed over lossy QUIC streams" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../../consensus/root.zig").block;
    const tx_mod = @import("../../chain/root.zig").transaction;
    const digest = @import("../../chain/root.zig").digest;
    const codec = @import("../../common/root.zig").codec;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer testing.allocator.free(zref);

    // Collect 4 diverse real Mainnet Zcash transactions (bounded <= 8 KiB each) from nu7.zref.
    const tx_cap: u32 = 8_192;
    var tx_raw: [4][tx_cap]u8 = undefined;
    var tx_len: [4]u32 = @splat(0);
    var tx_ids: [4]digest.Ids = undefined;
    var collected: u32 = 0;

    var ref_reader = try reference.Reader.init(zref);
    var blk_i: u32 = 0;
    while (blk_i < reference.count and collected < 4) : (blk_i += 1) {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count and collected < 4) : (ti += 1) {
            const t = try tx_mod.Tx.read(&tr);
            const want_large = (collected >= 2);
            if (t.raw.len <= tx_cap and (!want_large or t.raw.len >= 1_500)) {
                @memcpy(tx_raw[collected][0..t.raw.len], t.raw);
                tx_len[collected] = @intCast(t.raw.len);
                tx_ids[collected] = digest.ids(&t);
                collected += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 4), collected);

    // Multiplex all 4 real transactions simultaneously over lossy/reordered loopback QUIC streams.
    const Ep = TestEndpoint(4, 1_024, 32, 256);
    var cli_box = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(cli_box);
    var srv_box = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(srv_box);
    cli_box.* = .{};
    srv_box.* = .{};
    try cli_box.init_with(default_cfg(.client, 1_024, 32, 2_048, 1_024, 4));
    try srv_box.init_with(default_cfg(.server, 1_024, 32, 2_048, 1_024, 4));

    const ids = [_]u64{
        try cli_box.mux.open_stream(.bidi),
        try cli_box.mux.open_stream(.uni),
        try srv_box.mux.open_stream(.bidi),
        try srv_box.mux.open_stream(.uni),
    };
    const from_cli = [_]bool{ true, true, false, false };
    var sent: [4]u32 = @splat(0);
    var fin_sent: [4]bool = @splat(false);
    var recvd: [4]u32 = @splat(0);
    var fin_recvd: [4]bool = @splat(false);
    var rx_raw: [4][tx_cap]u8 = undefined;

    var prng = std.Random.DefaultPrng.init(0x2026_0707);
    const rng = prng.random();
    var net: ChaosNet = .{};
    var pkt_buf: [192]u8 = undefined;
    var step: u32 = 0;
    while (step < 12_000) : (step += 1) {
        for (0..4) |k| {
            const tx_m = if (from_cli[k]) &cli_box.mux else &srv_box.mux;
            const rx_m = if (from_cli[k]) &srv_box.mux else &cli_box.mux;
            if (sent[k] < tx_len[k]) {
                sent[k] += try tx_m.write_stream(ids[k], tx_raw[k][sent[k]..tx_len[k]]);
            }
            if (sent[k] == tx_len[k] and !fin_sent[k]) {
                try tx_m.finish_stream(ids[k]);
                fin_sent[k] = true;
            }
            if (!fin_recvd[k]) {
                if (rx_m.stream_info(ids[k]) catch null) |_| {
                    const rr = try rx_m.read_stream(ids[k], rx_raw[k][recvd[k]..]);
                    recvd[k] += rr.bytes;
                    if (rr.fin) fin_recvd[k] = true;
                }
            }
        }
        if (net.count < 56 and cli_box.mux.has_pending_frames()) {
            const b = try cli_box.build_packet(&pkt_buf);
            if (b.frames > 0) _ = net.push(true, b.pn, pkt_buf[0..b.len]);
        }
        if (net.count < 56 and srv_box.mux.has_pending_frames()) {
            const b = try srv_box.build_packet(&pkt_buf);
            if (b.frames > 0) _ = net.push(false, b.pn, pkt_buf[0..b.len]);
        }
        try net.step_one(rng, cli_box, srv_box);
        if (fin_recvd[0] and fin_recvd[1] and fin_recvd[2] and fin_recvd[3] and net.count == 0) {
            break;
        }
    }

    try testing.expect(net.dropped > 0 and net.duplicated > 0);
    for (0..4) |k| {
        try testing.expect(fin_recvd[k]);
        try testing.expectEqual(tx_len[k], recvd[k]);
        try testing.expectEqualSlices(u8, tx_raw[k][0..tx_len[k]], rx_raw[k][0..recvd[k]]);
        var tr = try codec.Reader.init(rx_raw[k][0..recvd[k]]);
        const parsed_tx = try tx_mod.Tx.read(&tr);
        try testing.expectEqual(@as(u32, 0), tr.left());
        try testing.expectEqual(tx_ids[k], digest.ids(&parsed_tx));
    }
}
