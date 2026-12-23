//! Native Zakura P2P v2 application wire protocol codecs.
//!
//! Covers raw stream frames, per-stream preludes, ALPN protocol parsing, control handshakes
//! (`ControlHello` / `ControlAck` with strict genesis/chain, network, version, and limit checks),
//! Stream 6 Version 3 regulated block sync, and Stream 5 Version 9 header sync.
//! Zero QUIC, zero sockets, zero heap allocation, and zero external dependencies.

const std = @import("std");
const assert = std.debug.assert;

pub const codec = @import("codec.zig");
pub const handshake = @import("handshake.zig");
pub const block_sync = @import("block_sync.zig");
pub const header_sync = @import("header_sync.zig");

// Top-level re-exports for callers integrating directly against `wire/v2/root.zig`.
pub const CodecError = codec.CodecError;
pub const Frame = codec.Frame;
pub const StreamPrelude = codec.StreamPrelude;
pub const PayloadLen = codec.PayloadLen;
pub const MessageRule = codec.MessageRule;
pub const BoundedReader = codec.BoundedReader;

pub const HandshakeError = handshake.HandshakeError;
pub const NetworkId = handshake.NetworkId;
pub const HandshakePath = handshake.HandshakePath;
pub const ControlRole = handshake.ControlRole;
pub const ControlLimits = handshake.ControlLimits;
pub const HandshakeConfig = handshake.HandshakeConfig;
pub const ControlHello = handshake.ControlHello;
pub const ControlValidation = handshake.ControlValidation;
pub const ControlAck = handshake.ControlAck;

pub const frame_header_bytes = codec.frame_header_bytes;
pub const stream_prelude_magic = codec.stream_prelude_magic;
pub const alpn_current = codec.alpn_current;
pub const protocol_version_min_native = codec.protocol_version_min_native;
pub const protocol_version_current = codec.protocol_version_current;

pub const frame_cap_carries_payload = codec.frame_cap_carries_payload;
pub const protocol_for_alpn = codec.protocol_for_alpn;
pub const frame_size = codec.frame_size;
pub const encode_frame = codec.encode_frame;
pub const decode_frame = codec.decode_frame;
pub const decode_frame_exact = codec.decode_frame_exact;
pub const check_frame_rules = codec.check_frame_rules;
pub const encode_stream_prelude = codec.encode_stream_prelude;
pub const decode_stream_prelude = codec.decode_stream_prelude;

pub const derive_dev_chain_id = handshake.derive_dev_chain_id;
pub const select_protocol = handshake.select_protocol;
pub const encode_control_hello = handshake.encode_control_hello;
pub const decode_control_hello = handshake.decode_control_hello;
pub const validate_control_hello = handshake.validate_control_hello;
pub const encode_control_ack = handshake.encode_control_ack;
pub const decode_control_ack = handshake.decode_control_ack;
pub const validate_control_ack = handshake.validate_control_ack;

comptime {
    assert(frame_header_bytes == 8);
    assert(protocol_version_current == 5);
    assert(block_sync.stream_kind == 6);
    assert(block_sync.stream_version == 3);
    assert(header_sync.stream_kind == 5);
    assert(header_sync.stream_version == 9);
}

const testing = std.testing;

test {
    // Pull in unit tests from all owned v2 submodules when running `tools/zig test
    // src/wire/v2/root.zig`.
    testing.refAllDecls(codec);
    testing.refAllDecls(handshake);
    testing.refAllDecls(block_sync);
    testing.refAllDecls(header_sync);
}

test "seeded property test for raw frames and stream preludes" {
    var prng = std.Random.DefaultPrng.init(0x7a6b_7632_0000_0001);
    const rand = prng.random();

    var payload_buf: [512]u8 = undefined;
    var wire_buf: [frame_header_bytes + 512]u8 = undefined;

    for (0..200) |_| {
        const msg_type = rand.int(u16);
        const flags = rand.int(u16);
        const len = rand.intRangeAtMost(usize, 0, payload_buf.len);
        rand.bytes(payload_buf[0..len]);

        const cap: u32 = frame_header_bytes + @as(u32, @intCast(len));
        const framed = try encode_frame(&wire_buf, msg_type, flags, payload_buf[0..len], cap);
        try testing.expectEqual(cap, try frame_size(framed, cap));
        const dec = try decode_frame_exact(framed, cap);
        try testing.expectEqual(msg_type, dec.message_type);
        try testing.expectEqual(flags, dec.flags);
        try testing.expectEqualSlices(u8, payload_buf[0..len], dec.payload);

        if (len > 0) {
            try testing.expectError(error.OversizedPayload, decode_frame_exact(framed, cap - 1));
        }
        const prelude = StreamPrelude{
            .stream_kind = rand.int(u16),
            .stream_version = rand.int(u16),
            .request_id = if (rand.boolean()) rand.int(u64) else null,
            .max_frame_bytes = rand.int(u32),
        };
        const p_bytes = try encode_stream_prelude(&wire_buf, &prelude);
        try testing.expectEqualDeep(prelude, try decode_stream_prelude(p_bytes));
    }
}

test "seeded property test for control hello and ack round-trips" {
    var prng = std.Random.DefaultPrng.init(0x7a6b_7632_0000_0002);
    const rand = prng.random();

    var node_id_buf: [handshake.max_node_id_bytes]u8 = undefined;
    var wire_buf: [512]u8 = undefined;

    for (0..150) |_| {
        const net: NetworkId = switch (rand.intRangeAtMost(u8, 0, 2)) {
            0 => .mainnet,
            1 => .testnet,
            2 => .regtest,
            else => unreachable,
        };
        const local = HandshakeConfig.for_network(net);
        const id_len = rand.intRangeAtMost(usize, 1, handshake.max_node_id_bytes);
        rand.bytes(node_id_buf[0..id_len]);

        var peer_nonce: [32]u8 = undefined;
        rand.bytes(&peer_nonce);
        const hello = ControlHello{
            .handshake_path = .native,
            .role = if (rand.boolean()) .initiator else .responder,
            .network_id = local.network_id,
            .chain_id = local.chain_id,
            .node_id = node_id_buf[0..id_len],
            .peer_nonce = peer_nonce,
            .capabilities = rand.int(u64),
            .required_channels = 0,
        };
        const encoded = try encode_control_hello(&wire_buf, &hello);
        const decoded = try decode_control_hello(encoded);
        try testing.expectEqualDeep(hello, decoded);

        const validation = ControlValidation{
            .local = &local,
            .authenticated_remote_id = node_id_buf[0..id_len],
            .selected_zakura_protocol = protocol_version_current,
            .handshake_path = .native,
            .remote_role = hello.role,
        };
        try validate_control_hello(&decoded, &validation);
    }
}

test "seeded fuzz test across all v2 decoders never panics or asserts on untrusted bytes" {
    var prng = std.Random.DefaultPrng.init(0x7a6b_7632_0000_0003);
    const rand = prng.random();

    var fuzz_buf: [512]u8 = undefined;
    for (0..600) |_| {
        const len = rand.intRangeAtMost(usize, 0, fuzz_buf.len);
        rand.bytes(fuzz_buf[0..len]);
        const sample = fuzz_buf[0..len];

        _ = frame_size(sample, 1024) catch {};
        _ = decode_frame(sample, 1024) catch {};
        _ = decode_frame_exact(sample, 1024) catch {};
        _ = decode_stream_prelude(sample) catch {};
        _ = decode_control_hello(sample) catch {};
        _ = decode_control_ack(sample) catch {};
        _ = block_sync.decode_payload(sample) catch {};
        _ = block_sync.decode_frame(sample, 1024) catch {};
        _ = header_sync.decode_frame(sample, header_sync.common_header_bytes, 4096) catch {};
        _ = header_sync.decode_frame(sample, header_sync.regtest_header_bytes, 4096) catch {};
    }
}

test "regtest header sync multi-header page and stream 6/5 combined streaming decode" {
    var stream_buf: [4096]u8 = undefined;
    var reg_headers: [3 * header_sync.regtest_header_bytes]u8 = undefined;
    @memset(&reg_headers, 0x55);
    for (0..3) |i| {
        const off = i * header_sync.regtest_header_bytes;
        std.mem.writeInt(u32, reg_headers[off..][0..4], 4, .little);
        reg_headers[off + 140] = 36;
    }
    const sizes = [_]u32{ 500, 1_000, 1_500 };

    const page_in = header_sync.HeadersInput{
        .subscription_id = 42,
        .initial_target_tip_hash = [_]u8{0x77} ** 32,
        .common_ancestor_height = 10,
        .common_ancestor_hash = [_]u8{0x88} ** 32,
        .reaches_initial_target = false,
        .tree_aux_schema = .none,
        .headers_bytes = &reg_headers,
        .body_sizes = &sizes,
        .tree_aux_records = &.{},
    };
    const f1 = try header_sync.encode_headers_frame(
        stream_buf[0..2048],
        &page_in,
        header_sync.regtest_header_bytes,
    );
    const f2 = try header_sync.encode_outcome_frame(
        stream_buf[f1.len..],
        &header_sync.HeadersOutcome{
            .subscription_id = 42,
            .initial_target_tip_hash = [_]u8{0x77} ** 32,
            .outcome = .subscription_closed,
        },
    );
    const combined = stream_buf[0 .. f1.len + f2.len];

    const d1 = try header_sync.decode_frame(
        combined,
        header_sync.regtest_header_bytes,
        header_sync.frame_cap,
    );
    try testing.expectEqual(@as(u32, 3), d1.message.headers.count);
    try testing.expectEqual(@as(u32, 1_500), d1.message.headers.body_size_at(2));

    const d2 = try header_sync.decode_frame(
        combined[d1.consumed..],
        header_sync.regtest_header_bytes,
        header_sync.frame_cap,
    );
    try testing.expectEqual(
        header_sync.OutcomeCode.subscription_closed,
        d2.message.headers_outcome.outcome,
    );
    try testing.expectEqual(combined.len, d1.consumed + d2.consumed);
}
