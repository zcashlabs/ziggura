//! Test-only endpoints for paired stream multiplexers.
const std = @import("std");
const assert = std.debug.assert;
const wire_frame = @import("../wire/frame.zig");
const streams = @import("root.zig");
const Role = streams.Role;
const RecvRange = streams.RecvRange;
const max_quic_offset = streams.max_quic_offset;
const min_send_ranges_per_stream = streams.min_send_ranges_per_stream;
const ByteRange = streams.ByteRange;
const InFlightFrame = streams.InFlightFrame;
const Error = streams.Error;
const Config = streams.Config;
const StreamSlot = streams.StreamSlot;
const StreamMux = streams.StreamMux;

const Packet = struct { pn: u64, len: u32, frames: u32 };

pub fn TestEndpoint(
    comptime slots: u32,
    comptime buf: u32,
    comptime rngs: u32,
    comptime infl: u32,
) type {
    return struct {
        stream_slots: [slots]StreamSlot = undefined,
        recv_bytes: [slots * buf]u8 = undefined,
        recv_ranges: [slots * rngs]RecvRange = undefined,
        send_bytes: [slots * buf]u8 = undefined,
        send_ranges: [slots * rngs]ByteRange = undefined,
        in_flight: [infl]InFlightFrame = undefined,
        mux: StreamMux = undefined,
        next_pn: u64 = 1,

        const Self = @This();

        pub fn init_with(self: *Self, cfg: Config) Error!void {
            assert(slots >= 1 and buf >= 1);
            assert(rngs >= min_send_ranges_per_stream and infl >= 1);
            self.mux = try StreamMux.init(.{
                .streams = &self.stream_slots,
                .recv_bytes = &self.recv_bytes,
                .recv_ranges = &self.recv_ranges,
                .send_bytes = &self.send_bytes,
                .send_ranges = &self.send_ranges,
                .in_flight = &self.in_flight,
            }, cfg);
            self.next_pn = 1;
        }

        pub fn build_packet(self: *Self, out: []u8) Error!Packet {
            assert(out.len > 0);
            assert(self.next_pn <= max_quic_offset);
            const pn = self.next_pn;
            var off: u32 = 0;
            var frames: u32 = 0;
            while (off < out.len) {
                const em = (try self.mux.poll_frame(pn, out[off..])) orelse break;
                off += em.bytes_written;
                frames += 1;
            }
            if (frames > 0) self.next_pn += 1;
            return .{ .pn = pn, .len = off, .frames = frames };
        }

        pub fn deliver_payload(self: *Self, payload: []const u8) Error!u32 {
            assert(payload.len <= 65_536);
            var off: u32 = 0;
            var frames: u32 = 0;
            while (off < payload.len) {
                const dec = wire_frame.decode_frame(payload[off..], .application) catch {
                    return error.WireError;
                };
                try self.mux.on_frame(dec.frame);
                off += dec.consumed;
                frames += 1;
            }
            assert(off == payload.len);
            return frames;
        }
    };
}

pub fn default_cfg(
    role: Role,
    buf: u32,
    rngs: u32,
    conn_win: u64,
    stream_win: u64,
    max_st: u64,
) Config {
    assert(buf >= 1 and rngs >= min_send_ranges_per_stream);
    assert(stream_win <= max_quic_offset and conn_win <= max_quic_offset);
    return .{
        .role = role,
        .recv_buf_per_stream = buf,
        .recv_ranges_per_stream = rngs,
        .send_buf_per_stream = buf,
        .send_ranges_per_stream = rngs,
        .local_initial_max_data = conn_win,
        .local_initial_max_stream_data_bidi_local = stream_win,
        .local_initial_max_stream_data_bidi_remote = stream_win,
        .local_initial_max_stream_data_uni = stream_win,
        .local_initial_max_streams_bidi = max_st,
        .local_initial_max_streams_uni = max_st,
        .peer_initial_max_data = conn_win,
        .peer_initial_max_stream_data_bidi_local = stream_win,
        .peer_initial_max_stream_data_bidi_remote = stream_win,
        .peer_initial_max_stream_data_uni = stream_win,
        .peer_initial_max_streams_bidi = max_st,
        .peer_initial_max_streams_uni = max_st,
        .auto_flow_control = true,
    };
}

pub const HalfSpec = struct {
    stream_id: u64,
    from_client: bool,
    payload_len: u32,
    written: u32 = 0,
    read_len: u32 = 0,
    fin_queued: bool = false,
    fin_read: bool = false,
    reset_at: ?u32 = null,
    reset_code: u64 = 0,
    reset_sent: bool = false,
    reset_acked: bool = false,
    stop_at: ?u32 = null,
    stop_code: u64 = 0,
    stop_sent: bool = false,
    src: [280]u8 = undefined,
    dst: [280]u8 = undefined,

    pub fn fill(self: *HalfSpec, rng: std.Random) void {
        assert(self.payload_len <= self.src.len);
        assert(self.written == 0);
        rng.bytes(self.src[0..self.payload_len]);
    }

    pub fn is_done(self: *const HalfSpec) bool {
        assert(self.read_len <= self.payload_len);
        assert(self.written <= self.payload_len);
        if (self.reset_at != null or self.stop_at != null) return self.reset_acked;
        return self.fin_read and self.read_len == self.payload_len;
    }
};

pub fn pump_half_write(spec: *HalfSpec, mux: *StreamMux, rng: std.Random) Error!void {
    assert(spec.written <= spec.payload_len);
    assert(spec.payload_len <= spec.src.len);
    if (spec.reset_sent or spec.fin_queued) return;
    const info = mux.stream_info(spec.stream_id) catch return;
    if (info.send_state.? == .reset_sent or info.send_state.? == .reset_recvd) {
        spec.reset_sent = true;
        return;
    }
    if (spec.reset_at) |r_at| {
        if (spec.written >= r_at) {
            try mux.reset_stream(spec.stream_id, spec.reset_code);
            spec.reset_sent = true;
            return;
        }
    }
    if (spec.written < spec.payload_len) {
        const chunk = 1 + rng.uintLessThan(u32, 37);
        const end = @min(spec.written + chunk, spec.payload_len);
        const n = try mux.write_stream(spec.stream_id, spec.src[spec.written..end]);
        spec.written += n;
    }
    if (spec.written == spec.payload_len and spec.reset_at == null) {
        try mux.finish_stream(spec.stream_id);
        spec.fin_queued = true;
    }
}

pub fn pump_half_read(spec: *HalfSpec, mux: *StreamMux, rng: std.Random) Error!void {
    assert(spec.read_len <= spec.dst.len);
    assert(spec.payload_len <= spec.dst.len);
    if (spec.is_done()) return;
    const info = mux.stream_info(spec.stream_id) catch return;
    if (info.recv_state.? == .reset_recvd or info.recv_state.? == .reset_read) {
        const code = try mux.ack_reset(spec.stream_id);
        const want = if (spec.stop_at != null) spec.stop_code else spec.reset_code;
        assert(code == want);
        spec.reset_acked = true;
        return;
    }
    if (spec.stop_at) |s_at| {
        if (!spec.stop_sent and spec.read_len >= s_at) {
            try mux.stop_sending(spec.stream_id, spec.stop_code);
            spec.stop_sent = true;
            return;
        }
    }
    const want = 1 + rng.uintLessThan(u32, 29);
    const space = spec.dst.len - spec.read_len;
    const end = spec.read_len + @min(want, space);
    const rr = try mux.read_stream(spec.stream_id, spec.dst[spec.read_len..end]);
    spec.read_len += rr.bytes;
    if (rr.fin) spec.fin_read = true;
}

pub fn init_chaos_specs(
    cli: *StreamMux,
    srv: *StreamMux,
    rng: std.Random,
) Error![9]HalfSpec {
    assert(cli.config.role == .client);
    assert(srv.config.role == .server);
    const c_b0 = try cli.open_stream(.bidi); // 0
    const s_b0 = try srv.open_stream(.bidi); // 1
    const c_u0 = try cli.open_stream(.uni); // 2
    const s_u0 = try srv.open_stream(.uni); // 3
    const c_u1 = try cli.open_stream(.uni); // 6 (client resets mid-stream)
    const s_b1 = try srv.open_stream(.bidi); // 5 (client sends STOP_SENDING)

    var specs = [9]HalfSpec{
        .{ .stream_id = c_b0, .from_client = true, .payload_len = 240 },
        .{ .stream_id = c_b0, .from_client = false, .payload_len = 200 },
        .{ .stream_id = s_b0, .from_client = false, .payload_len = 185 },
        .{ .stream_id = s_b0, .from_client = true, .payload_len = 215 },
        .{ .stream_id = c_u0, .from_client = true, .payload_len = 165 },
        .{ .stream_id = s_u0, .from_client = false, .payload_len = 145 },
        .{
            .stream_id = c_u1,
            .from_client = true,
            .payload_len = 120,
            .reset_at = 40,
            .reset_code = 0xbeef,
        },
        .{
            .stream_id = s_b1,
            .from_client = false,
            .payload_len = 180,
            .stop_at = 24,
            .stop_code = 0xcafe,
        },
        .{ .stream_id = s_b1, .from_client = true, .payload_len = 32 },
    };
    for (&specs) |*sp| sp.fill(rng);
    return specs;
}
