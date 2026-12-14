//! Zakura P2P v2 control handshake codecs and strict chain/network/version validation.
//!
//! Interoperates with Zakura `ControlHello` (`ZAKCTRL\0`) and `ControlAck` (`ZAKACK\0\0`)
//! payloads under `p2p-v2/5`, with zero heap allocation and no transport or socket I/O.

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const codec = @import("codec.zig");

/// Magic bytes for Zakura control hello and control acknowledgement messages.
pub const control_hello_magic = [8]u8{ 'Z', 'A', 'K', 'C', 'T', 'R', 'L', 0 };
pub const control_ack_magic = [8]u8{ 'Z', 'A', 'K', 'A', 'C', 'K', 0, 0 };

/// Control handshake encoding version written and required as minimum.
pub const control_version_current: u16 = 1;

/// Native Zakura P2P v2 protocol versions.
pub const protocol_version_min_native: u16 = codec.protocol_version_min_native;
pub const protocol_version_current: u16 = codec.protocol_version_current;

/// Hard bounds on control handshake payloads and bounded identity fields.
pub const max_control_payload_bytes: u32 = 16 * 1024;
pub const max_node_id_bytes: u32 = 128;
pub const control_limits_bytes: u32 = 16;
pub const control_hello_fixed_bytes: u32 = 212;
pub const control_ack_fixed_bytes: u32 = 108;

/// Default local limits advertised in Zakura control handshakes.
pub const local_max_control_frame_bytes: u32 = 1024 * 1024;
pub const local_max_message_bytes: u32 = 4 * 1024 * 1024;
pub const local_max_open_streams: u16 = 1024;
pub const local_max_inbound_queue_depth: u16 = 4096;
pub const local_max_idle_timeout_millis: u32 = 10 * 60 * 1000;

/// Service capability bits negotiated in Zakura P2P v2 control handshakes.
pub const cap_block_sync_regulated: u64 = 1 << 8;
pub const cap_discovery: u64 = 1 << 9;
pub const cap_header_sync: u64 = 1 << 10;

/// BLAKE2b-256 personalization for private dev cohort chain-ID derivation.
pub const dev_cohort_personalization = [16]u8{
    'z', 'e', 'b', 'r', 'a', '-', 'z', 'k', '-', 'c', 'o', 'h', 'o', 'r', 't', '1',
};

/// Canonical Zcash Mainnet genesis block hash in internal wire byte order.
/// Display hex: `00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08`.
pub const genesis_hash_mainnet = [32]u8{
    0x08, 0xce, 0x3d, 0x97, 0x31, 0xb0, 0x00, 0xc0,
    0x83, 0x38, 0x45, 0x5c, 0x8a, 0x4a, 0x6b, 0xd0,
    0x5d, 0xa1, 0x6e, 0x26, 0xb1, 0x1d, 0xaa, 0x1b,
    0x91, 0x71, 0x84, 0xec, 0xe8, 0x0f, 0x04, 0x00,
};

/// Canonical Zcash Testnet genesis block hash in internal wire byte order.
/// Display hex: `05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38`.
pub const genesis_hash_testnet = [32]u8{
    0x38, 0x2c, 0x4a, 0x33, 0x26, 0x61, 0xc7, 0xed,
    0x06, 0x71, 0xf3, 0x2a, 0x34, 0xd7, 0x24, 0x61,
    0x9f, 0x08, 0x6c, 0x61, 0x87, 0x3b, 0xce, 0x7c,
    0x99, 0x85, 0x9d, 0xd9, 0x92, 0x0a, 0xa6, 0x05,
};

/// Canonical Zcash Regtest genesis block hash in internal wire byte order.
/// Display hex: `029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327`.
pub const genesis_hash_regtest = [32]u8{
    0x27, 0xe3, 0x01, 0x34, 0xd6, 0x20, 0xe9, 0xfe,
    0x61, 0xf7, 0x19, 0x93, 0x83, 0x20, 0xba, 0xb6,
    0x3e, 0x7e, 0x72, 0xc9, 0x1b, 0x5e, 0x23, 0x02,
    0x56, 0x76, 0xf9, 0x0e, 0xd8, 0x11, 0x9f, 0x02,
};

comptime {
    assert(control_limits_bytes == 4 + 4 + 2 + 2 + 4);
    assert(control_hello_fixed_bytes == 8 + 2 + 2 + 1 + 1 + 4 + 32 + 2 + 128 + 8 + 8 + 16);
    assert(control_ack_fixed_bytes == 8 + 2 + 2 + 32 + 32 + 8 + 8 + 16);
    assert(control_hello_fixed_bytes + max_node_id_bytes <= max_control_payload_bytes);
    assert(control_ack_fixed_bytes <= max_control_payload_bytes);
    assert(local_max_control_frame_bytes <= local_max_message_bytes);
}

/// Explicit error set for control handshake encoding, decoding, and policy validation.
pub const HandshakeError = error{
    BufferTooSmall,
    ControlNonceMismatch,
    EmptyNodeId,
    IdentityMismatch,
    IncompatibleProtocol,
    InvalidHandshakePath,
    InvalidNetworkId,
    InvalidRole,
    MalformedControl,
    MissingRequiredCapability,
    OversizedPayload,
    ResourceLimit,
    TranscriptMismatch,
    Truncated,
    UnofferedCapability,
    UnsupportedControlVersion,
    UpgradeNonceMismatch,
    WrongChain,
    WrongNetwork,
};

/// Pinned Zakura network identifier wire values.
pub const NetworkId = enum(u32) {
    mainnet = 1,
    testnet = 2,
    regtest = 3,
    configured = 4,

    pub fn from_u32(value: u32) HandshakeError!NetworkId {
        return switch (value) {
            1 => .mainnet,
            2 => .testnet,
            3 => .regtest,
            4 => .configured,
            else => error.InvalidNetworkId,
        };
    }
};

/// Whether a control handshake binds to a legacy TCP upgrade transcript or runs natively.
pub const HandshakePath = enum(u8) {
    upgraded = 0,
    native = 1,

    pub fn from_u8(value: u8) HandshakeError!HandshakePath {
        return switch (value) {
            0 => .upgraded,
            1 => .native,
            else => error.InvalidHandshakePath,
        };
    }
};

/// Peer role within the control handshake exchange.
pub const ControlRole = enum(u8) {
    initiator = 1,
    responder = 2,

    pub fn from_u8(value: u8) HandshakeError!ControlRole {
        return switch (value) {
            1 => .initiator,
            2 => .responder,
            else => error.InvalidRole,
        };
    }
};

/// Resource limits exchanged in `ControlHello` and `ControlAck` (16 bytes LE).
pub const ControlLimits = struct {
    max_frame_bytes: u32 = local_max_control_frame_bytes,
    max_message_bytes: u32 = local_max_message_bytes,
    max_open_streams: u16 = local_max_open_streams,
    max_inbound_queue_depth: u16 = local_max_inbound_queue_depth,
    idle_timeout_millis: u32 = local_max_idle_timeout_millis,
};

/// Local policy used to validate incoming control handshakes.
pub const HandshakeConfig = struct {
    protocol_min: u16 = protocol_version_min_native,
    protocol_max: u16 = protocol_version_current,
    network_id: NetworkId,
    chain_id: [32]u8,
    required_capabilities: u64 = 0,
    supported_capabilities: u64 = 0,
    supported_channels: u64 = 0,
    max_control_frame_bytes: u32 = local_max_control_frame_bytes,
    max_message_bytes: u32 = local_max_message_bytes,
    max_open_streams: u16 = local_max_open_streams,
    max_inbound_queue_depth: u16 = local_max_inbound_queue_depth,
    max_idle_timeout_millis: u32 = local_max_idle_timeout_millis,

    /// Builds a strict standard network config pinned to its canonical genesis hash.
    pub fn for_network(network_id: NetworkId) HandshakeConfig {
        assert(network_id != .configured);
        const chain_id = switch (network_id) {
            .mainnet => genesis_hash_mainnet,
            .testnet => genesis_hash_testnet,
            .regtest => genesis_hash_regtest,
            .configured => unreachable,
        };
        const cfg = HandshakeConfig{
            .network_id = network_id,
            .chain_id = chain_id,
        };
        cfg.assert_valid();
        return cfg;
    }

    /// Builds a private dev-cohort overlay config bound to `genesis_hash` and non-empty `tag`.
    pub fn for_dev_cohort(genesis_hash: [32]u8, tag: []const u8) HandshakeConfig {
        assert(tag.len > 0);
        const chain_id = derive_dev_chain_id(genesis_hash, tag);
        const cfg = HandshakeConfig{
            .network_id = .configured,
            .chain_id = chain_id,
        };
        cfg.assert_valid();
        return cfg;
    }

    pub fn assert_valid(self: HandshakeConfig) void {
        assert(self.protocol_min <= self.protocol_max);
        assert(self.max_control_frame_bytes > codec.frame_header_bytes);
        assert(self.max_message_bytes >= self.max_control_frame_bytes);
        assert(self.max_open_streams > 0);
        assert(self.max_inbound_queue_depth > 0);
        assert(self.max_idle_timeout_millis > 0);
        switch (self.network_id) {
            .mainnet => assert(std.mem.eql(u8, &self.chain_id, &genesis_hash_mainnet)),
            .testnet => assert(std.mem.eql(u8, &self.chain_id, &genesis_hash_testnet)),
            .regtest => assert(std.mem.eql(u8, &self.chain_id, &genesis_hash_regtest)),
            .configured => {},
        }
    }
};

/// Authenticated Zakura control hello payload (`node_id` borrows input bytes on decode).
pub const ControlHello = struct {
    magic: [8]u8 = control_hello_magic,
    control_version: u16 = control_version_current,
    selected_zakura_protocol: u16 = protocol_version_current,
    handshake_path: HandshakePath,
    role: ControlRole,
    network_id: NetworkId,
    chain_id: [32]u8,
    node_id: []const u8,
    peer_nonce: [32]u8,
    initiator_upgrade_nonce: [32]u8 = [_]u8{0} ** 32,
    responder_upgrade_nonce: [32]u8 = [_]u8{0} ** 32,
    legacy_upgrade_transcript: [32]u8 = [_]u8{0} ** 32,
    capabilities: u64 = 0,
    required_channels: u64 = 0,
    initial_limits: ControlLimits = .{},
};

/// Expected context required to validate a decoded peer `ControlHello`.
pub const ControlValidation = struct {
    local: *const HandshakeConfig,
    authenticated_remote_id: []const u8,
    selected_zakura_protocol: u16,
    handshake_path: HandshakePath,
    remote_role: ControlRole,
    initiator_upgrade_nonce: [32]u8 = [_]u8{0} ** 32,
    responder_upgrade_nonce: [32]u8 = [_]u8{0} ** 32,
    legacy_upgrade_transcript: [32]u8 = [_]u8{0} ** 32,
};

/// Authenticated Zakura control acknowledgement payload.
pub const ControlAck = struct {
    magic: [8]u8 = control_ack_magic,
    control_version: u16 = control_version_current,
    selected_zakura_protocol: u16 = protocol_version_current,
    peer_nonce: [32]u8,
    remote_peer_nonce: [32]u8,
    accepted_capabilities: u64 = 0,
    accepted_channels: u64 = 0,
    accepted_limits: ControlLimits = .{},
};

/// Derives the domain-separated BLAKE2b-256 chain ID for a private dev cohort.
pub fn derive_dev_chain_id(genesis_hash: [32]u8, tag: []const u8) [32]u8 {
    assert(tag.len > 0);
    var state = Blake2b256.init(.{ .context = dev_cohort_personalization });
    state.update(&genesis_hash);
    state.update(tag);
    var out: [32]u8 = undefined;
    state.final(&out);
    assert(!std.mem.eql(u8, &out, &genesis_hash));
    return out;
}

/// Selects the highest shared Zakura protocol version in the intersection of both ranges.
pub fn select_protocol(
    local_min: u16,
    local_max: u16,
    remote_min: u16,
    remote_max: u16,
) HandshakeError!u16 {
    if (local_min > local_max) return error.IncompatibleProtocol;
    if (remote_min > remote_max) return error.IncompatibleProtocol;
    const selected = @min(local_max, remote_max);
    if (selected < local_min or selected < remote_min) return error.IncompatibleProtocol;
    assert(selected >= local_min and selected <= local_max);
    assert(selected >= remote_min and selected <= remote_max);
    return selected;
}

/// Encodes `hello` into `buffer`, enforcing node-ID and hard control payload bounds.
pub fn encode_control_hello(
    buffer: []u8,
    hello: *const ControlHello,
) HandshakeError![]const u8 {
    if (hello.node_id.len == 0) return error.EmptyNodeId;
    if (hello.node_id.len > max_node_id_bytes) return error.OversizedPayload;

    const node_len: u16 = @intCast(hello.node_id.len);
    const total: u32 = control_hello_fixed_bytes + node_len;
    assert(total <= max_control_payload_bytes);
    if (buffer.len < total) return error.BufferTooSmall;

    const target = buffer[0..total];
    assert(!codec.slices_overlap(target, hello.node_id));

    @memcpy(target[0..8], &hello.magic);
    std.mem.writeInt(u16, target[8..10], hello.control_version, .little);
    std.mem.writeInt(u16, target[10..12], hello.selected_zakura_protocol, .little);
    target[12] = @intFromEnum(hello.handshake_path);
    target[13] = @intFromEnum(hello.role);
    std.mem.writeInt(u32, target[14..18], @intFromEnum(hello.network_id), .little);
    @memcpy(target[18..50], &hello.chain_id);
    std.mem.writeInt(u16, target[50..52], node_len, .little);
    @memcpy(target[52 .. 52 + node_len], hello.node_id);

    const tail = target[52 + node_len ..];
    assert(tail.len == 160);
    @memcpy(tail[0..32], &hello.peer_nonce);
    @memcpy(tail[32..64], &hello.initiator_upgrade_nonce);
    @memcpy(tail[64..96], &hello.responder_upgrade_nonce);
    @memcpy(tail[96..128], &hello.legacy_upgrade_transcript);
    std.mem.writeInt(u64, tail[128..136], hello.capabilities, .little);
    std.mem.writeInt(u64, tail[136..144], hello.required_channels, .little);
    write_limits(tail[144..160], &hello.initial_limits);
    return target;
}

/// Decodes a `ControlHello` under the 16 KiB hard control cap.
/// Trailing append-only extension bytes for future control versions are ignored per spec.
pub fn decode_control_hello(bytes: []const u8) HandshakeError!ControlHello {
    if (bytes.len > max_control_payload_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(bytes);

    const magic = reader.read_array(8) catch return error.Truncated;
    const ctrl_ver = reader.read_u16() catch return error.Truncated;
    const proto_ver = reader.read_u16() catch return error.Truncated;
    const path = try HandshakePath.from_u8(reader.read_u8() catch return error.Truncated);
    const role = try ControlRole.from_u8(reader.read_u8() catch return error.Truncated);
    const net_id = try NetworkId.from_u32(reader.read_u32() catch return error.Truncated);
    const chain_id = reader.read_array(32) catch return error.Truncated;

    const node_len = reader.read_u16() catch return error.Truncated;
    if (node_len == 0) return error.EmptyNodeId;
    if (node_len > max_node_id_bytes) return error.OversizedPayload;
    const node_id = reader.read_bytes(node_len) catch return error.Truncated;

    const peer_nonce = reader.read_array(32) catch return error.Truncated;
    const init_nonce = reader.read_array(32) catch return error.Truncated;
    const resp_nonce = reader.read_array(32) catch return error.Truncated;
    const transcript = reader.read_array(32) catch return error.Truncated;
    const capabilities = reader.read_u64() catch return error.Truncated;
    const required_channels = reader.read_u64() catch return error.Truncated;
    const limits = try read_limits(&reader);

    assert(node_id.len >= 1);
    assert(node_id.len <= max_node_id_bytes);
    return ControlHello{
        .magic = magic,
        .control_version = ctrl_ver,
        .selected_zakura_protocol = proto_ver,
        .handshake_path = path,
        .role = role,
        .network_id = net_id,
        .chain_id = chain_id,
        .node_id = node_id,
        .peer_nonce = peer_nonce,
        .initiator_upgrade_nonce = init_nonce,
        .responder_upgrade_nonce = resp_nonce,
        .legacy_upgrade_transcript = transcript,
        .capabilities = capabilities,
        .required_channels = required_channels,
        .initial_limits = limits,
    };
}

/// Validates a peer `ControlHello` strictly against network, genesis/chain, version, and policy.
pub fn validate_control_hello(
    hello: *const ControlHello,
    expected: *const ControlValidation,
) HandshakeError!void {
    expected.local.assert_valid();
    assert(expected.authenticated_remote_id.len >= 1);
    assert(expected.authenticated_remote_id.len <= max_node_id_bytes);

    if (!std.mem.eql(u8, &hello.magic, &control_hello_magic)) return error.MalformedControl;
    if (hello.control_version < control_version_current) return error.UnsupportedControlVersion;
    if (hello.selected_zakura_protocol != expected.selected_zakura_protocol) {
        return error.IncompatibleProtocol;
    }
    if (hello.selected_zakura_protocol < expected.local.protocol_min or
        hello.selected_zakura_protocol > expected.local.protocol_max)
    {
        return error.IncompatibleProtocol;
    }
    if (hello.handshake_path != expected.handshake_path) return error.MalformedControl;
    if (hello.role != expected.remote_role) return error.MalformedControl;
    if (hello.network_id != expected.local.network_id) return error.WrongNetwork;
    if (!std.mem.eql(u8, &hello.chain_id, &expected.local.chain_id)) return error.WrongChain;
    if (!std.mem.eql(u8, hello.node_id, expected.authenticated_remote_id)) {
        return error.IdentityMismatch;
    }
    if ((hello.capabilities & expected.local.required_capabilities) !=
        expected.local.required_capabilities)
    {
        return error.MissingRequiredCapability;
    }
    if ((hello.required_channels & ~expected.local.supported_channels) != 0) {
        return error.MissingRequiredCapability;
    }
    try validate_limits(hello.initial_limits, expected.local);
    try validate_hello_path_bindings(hello, expected);
}

/// Encodes `ack` into `buffer` (exact 108 bytes).
pub fn encode_control_ack(buffer: []u8, ack: *const ControlAck) HandshakeError![]const u8 {
    if (buffer.len < control_ack_fixed_bytes) return error.BufferTooSmall;
    const target = buffer[0..control_ack_fixed_bytes];
    @memcpy(target[0..8], &ack.magic);
    std.mem.writeInt(u16, target[8..10], ack.control_version, .little);
    std.mem.writeInt(u16, target[10..12], ack.selected_zakura_protocol, .little);
    @memcpy(target[12..44], &ack.peer_nonce);
    @memcpy(target[44..76], &ack.remote_peer_nonce);
    std.mem.writeInt(u64, target[76..84], ack.accepted_capabilities, .little);
    std.mem.writeInt(u64, target[84..92], ack.accepted_channels, .little);
    write_limits(target[92..108], &ack.accepted_limits);
    assert(target.len == control_ack_fixed_bytes);
    assert(target.len <= max_control_payload_bytes);
    return target;
}

/// Decodes a `ControlAck` under the 16 KiB hard control cap (append-only tail ignored).
pub fn decode_control_ack(bytes: []const u8) HandshakeError!ControlAck {
    if (bytes.len > max_control_payload_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(bytes);

    const magic = reader.read_array(8) catch return error.Truncated;
    const ctrl_ver = reader.read_u16() catch return error.Truncated;
    const proto_ver = reader.read_u16() catch return error.Truncated;
    const peer_nonce = reader.read_array(32) catch return error.Truncated;
    const remote_peer_nonce = reader.read_array(32) catch return error.Truncated;
    const accepted_capabilities = reader.read_u64() catch return error.Truncated;
    const accepted_channels = reader.read_u64() catch return error.Truncated;
    const accepted_limits = try read_limits(&reader);

    assert(bytes.len >= control_ack_fixed_bytes);
    assert(bytes.len <= max_control_payload_bytes);
    return ControlAck{
        .magic = magic,
        .control_version = ctrl_ver,
        .selected_zakura_protocol = proto_ver,
        .peer_nonce = peer_nonce,
        .remote_peer_nonce = remote_peer_nonce,
        .accepted_capabilities = accepted_capabilities,
        .accepted_channels = accepted_channels,
        .accepted_limits = accepted_limits,
    };
}

/// Validates a peer `ControlAck` against the exact control nonce exchange and requested limits.
pub fn validate_control_ack(
    ack: *const ControlAck,
    selected_zakura_protocol: u16,
    local_peer_nonce: [32]u8,
    remote_peer_nonce: [32]u8,
    offered_capabilities: u64,
    requested_limits: *const ControlLimits,
    local: *const HandshakeConfig,
) HandshakeError!void {
    local.assert_valid();
    assert(selected_zakura_protocol >= local.protocol_min);
    assert(selected_zakura_protocol <= local.protocol_max);

    if (!std.mem.eql(u8, &ack.magic, &control_ack_magic)) return error.MalformedControl;
    if (ack.control_version < control_version_current) return error.MalformedControl;
    if (ack.selected_zakura_protocol != selected_zakura_protocol) {
        return error.IncompatibleProtocol;
    }
    if (!std.mem.eql(u8, &ack.remote_peer_nonce, &local_peer_nonce)) {
        return error.ControlNonceMismatch;
    }
    if (!std.mem.eql(u8, &ack.peer_nonce, &remote_peer_nonce)) {
        return error.ControlNonceMismatch;
    }
    if ((ack.accepted_capabilities & ~offered_capabilities) != 0) {
        return error.UnofferedCapability;
    }
    try validate_limits(ack.accepted_limits, local);
    if (ack.accepted_limits.max_frame_bytes > requested_limits.max_frame_bytes) {
        return error.ResourceLimit;
    }
    if (ack.accepted_limits.max_message_bytes > requested_limits.max_message_bytes) {
        return error.ResourceLimit;
    }
    if (ack.accepted_limits.max_open_streams > requested_limits.max_open_streams) {
        return error.ResourceLimit;
    }
    if (ack.accepted_limits.max_inbound_queue_depth > requested_limits.max_inbound_queue_depth) {
        return error.ResourceLimit;
    }
    if (ack.accepted_limits.idle_timeout_millis > requested_limits.idle_timeout_millis) {
        return error.ResourceLimit;
    }
}

fn validate_hello_path_bindings(
    hello: *const ControlHello,
    expected: *const ControlValidation,
) HandshakeError!void {
    assert(hello.handshake_path == expected.handshake_path);
    const zero_32 = [_]u8{0} ** 32;
    switch (expected.handshake_path) {
        .upgraded => {
            if (!std.mem.eql(u8, &hello.initiator_upgrade_nonce, &expected.initiator_upgrade_nonce))
                return error.UpgradeNonceMismatch;
            if (!std.mem.eql(u8, &hello.responder_upgrade_nonce, &expected.responder_upgrade_nonce))
                return error.UpgradeNonceMismatch;
            if (!std.mem.eql(
                u8,
                &hello.legacy_upgrade_transcript,
                &expected.legacy_upgrade_transcript,
            )) return error.TranscriptMismatch;
        },
        .native => {
            if (!std.mem.eql(u8, &hello.initiator_upgrade_nonce, &zero_32)) {
                return error.UpgradeNonceMismatch;
            }
            if (!std.mem.eql(u8, &hello.responder_upgrade_nonce, &zero_32)) {
                return error.UpgradeNonceMismatch;
            }
            if (!std.mem.eql(u8, &hello.legacy_upgrade_transcript, &zero_32)) {
                return error.TranscriptMismatch;
            }
        },
    }
    assert(hello.control_version >= control_version_current);
}

fn validate_limits(limits: ControlLimits, local: *const HandshakeConfig) HandshakeError!void {
    local.assert_valid();
    if (!codec.frame_cap_carries_payload(limits.max_frame_bytes)) return error.ResourceLimit;
    if (limits.max_frame_bytes > local.max_message_bytes) return error.ResourceLimit;
    if (limits.max_message_bytes == 0) return error.ResourceLimit;
    if (limits.max_message_bytes > local.max_message_bytes) return error.ResourceLimit;
    if (limits.max_open_streams == 0) return error.ResourceLimit;
    if (limits.max_open_streams > local.max_open_streams) return error.ResourceLimit;
    if (limits.max_inbound_queue_depth == 0) return error.ResourceLimit;
    if (limits.max_inbound_queue_depth > local.max_inbound_queue_depth) {
        return error.ResourceLimit;
    }
    if (limits.idle_timeout_millis == 0) return error.ResourceLimit;
    if (limits.idle_timeout_millis > local.max_idle_timeout_millis) return error.ResourceLimit;
    assert(limits.max_frame_bytes > codec.frame_header_bytes);
}

fn write_limits(target: *[control_limits_bytes]u8, limits: *const ControlLimits) void {
    assert(target.len == control_limits_bytes);
    std.mem.writeInt(u32, target[0..4], limits.max_frame_bytes, .little);
    std.mem.writeInt(u32, target[4..8], limits.max_message_bytes, .little);
    std.mem.writeInt(u16, target[8..10], limits.max_open_streams, .little);
    std.mem.writeInt(u16, target[10..12], limits.max_inbound_queue_depth, .little);
    std.mem.writeInt(u32, target[12..16], limits.idle_timeout_millis, .little);
    assert(std.mem.readInt(u32, target[0..4], .little) == limits.max_frame_bytes);
}

fn read_limits(reader: *codec.BoundedReader) HandshakeError!ControlLimits {
    const start_rem = reader.remaining();
    const max_frame_bytes = reader.read_u32() catch return error.Truncated;
    const max_message_bytes = reader.read_u32() catch return error.Truncated;
    const max_open_streams = reader.read_u16() catch return error.Truncated;
    const max_inbound_queue_depth = reader.read_u16() catch return error.Truncated;
    const idle_timeout_millis = reader.read_u32() catch return error.Truncated;
    assert(start_rem - reader.remaining() == control_limits_bytes);
    assert(control_limits_bytes == 16);
    return ControlLimits{
        .max_frame_bytes = max_frame_bytes,
        .max_message_bytes = max_message_bytes,
        .max_open_streams = max_open_streams,
        .max_inbound_queue_depth = max_inbound_queue_depth,
        .idle_timeout_millis = idle_timeout_millis,
    };
}

const testing = std.testing;

test "mainnet genesis hash matches double-sha256 of embedded mainnet block 0 header" {
    const genesis_block = @embedFile("../../testdata/mainnet/main-0.bin");
    var first: [32]u8 = undefined;
    var second: [32]u8 = undefined;
    Sha256.hash(genesis_block[0..1487], &first, .{});
    Sha256.hash(&first, &second, .{});
    try testing.expectEqualSlices(u8, &genesis_hash_mainnet, &second);

    // Cohort derivation is deterministic, tag-sensitive, and never equals bare genesis.
    const c1 = derive_dev_chain_id(genesis_hash_mainnet, "alpha-cohort");
    const c2 = derive_dev_chain_id(genesis_hash_mainnet, "alpha-cohort");
    const c3 = derive_dev_chain_id(genesis_hash_mainnet, "beta-cohort");
    try testing.expectEqualSlices(u8, &c1, &c2);
    try testing.expect(!std.mem.eql(u8, &c1, &genesis_hash_mainnet));
    try testing.expect(!std.mem.eql(u8, &c1, &c3));
}

test "control hello encode, decode, append-only extension, and strict validation" {
    const local = HandshakeConfig.for_network(.mainnet);
    const remote_id = [_]u8{0x42} ** 32;
    const hello = ControlHello{
        .handshake_path = .native,
        .role = .initiator,
        .network_id = .mainnet,
        .chain_id = genesis_hash_mainnet,
        .node_id = &remote_id,
        .peer_nonce = [_]u8{0x11} ** 32,
        .capabilities = cap_block_sync_regulated | cap_header_sync,
    };

    var buf: [512]u8 = undefined;
    const encoded = try encode_control_hello(&buf, &hello);
    // 212 fixed bytes + 32 node_id bytes = 244 bytes.
    try testing.expectEqual(@as(usize, 244), encoded.len);
    try testing.expectEqualSlices(u8, "ZAKCTRL\x00", encoded[0..8]);

    const decoded = try decode_control_hello(encoded);
    try testing.expectEqualDeep(hello, decoded);

    // Append-only extension bytes for future control versions are tolerated within 16 KiB.
    var ext_buf: [256]u8 = undefined;
    @memcpy(ext_buf[0..244], encoded);
    std.mem.writeInt(u16, ext_buf[8..10], 2, .little);
    ext_buf[244] = 0xde;
    ext_buf[245] = 0xad;
    const future = try decode_control_hello(ext_buf[0..246]);
    try testing.expectEqual(@as(u16, 2), future.control_version);

    const validation = ControlValidation{
        .local = &local,
        .authenticated_remote_id = &remote_id,
        .selected_zakura_protocol = protocol_version_current,
        .handshake_path = .native,
        .remote_role = .initiator,
    };
    try validate_control_hello(&decoded, &validation);
    try validate_control_hello(&future, &validation);

    // Every strict prefix truncates.
    for (0..encoded.len) |cut| {
        try testing.expectError(error.Truncated, decode_control_hello(encoded[0..cut]));
    }
}

test "control hello rejects wrong network, wrong chain/genesis, version, identity, limits" {
    var local = HandshakeConfig.for_network(.mainnet);
    local.required_capabilities = cap_header_sync;
    local.supported_channels = 0x0f;
    const remote_id = [_]u8{0x21} ** 32;
    const base = ControlHello{
        .handshake_path = .native,
        .role = .responder,
        .network_id = .mainnet,
        .chain_id = genesis_hash_mainnet,
        .node_id = &remote_id,
        .peer_nonce = [_]u8{0xaa} ** 32,
        .capabilities = cap_header_sync,
        .required_channels = 0x01,
    };
    const expected = ControlValidation{
        .local = &local,
        .authenticated_remote_id = &remote_id,
        .selected_zakura_protocol = protocol_version_current,
        .handshake_path = .native,
        .remote_role = .responder,
    };
    try validate_control_hello(&base, &expected);

    var bad = base;
    bad.network_id = .testnet;
    try testing.expectError(error.WrongNetwork, validate_control_hello(&bad, &expected));

    bad = base;
    bad.chain_id = genesis_hash_testnet;
    try testing.expectError(error.WrongChain, validate_control_hello(&bad, &expected));

    bad = base;
    bad.control_version = 0;
    try testing.expectError(
        error.UnsupportedControlVersion,
        validate_control_hello(&bad, &expected),
    );

    bad = base;
    bad.selected_zakura_protocol = 4;
    try testing.expectError(error.IncompatibleProtocol, validate_control_hello(&bad, &expected));

    const wrong_id = [_]u8{0x99} ** 32;
    bad = base;
    bad.node_id = &wrong_id;
    try testing.expectError(error.IdentityMismatch, validate_control_hello(&bad, &expected));

    bad = base;
    bad.capabilities = 0;
    try testing.expectError(
        error.MissingRequiredCapability,
        validate_control_hello(&bad, &expected),
    );

    bad = base;
    bad.initial_limits.max_frame_bytes = codec.frame_header_bytes;
    try testing.expectError(error.ResourceLimit, validate_control_hello(&bad, &expected));

    bad = base;
    bad.legacy_upgrade_transcript = [_]u8{1} ** 32;
    try testing.expectError(error.TranscriptMismatch, validate_control_hello(&bad, &expected));
}

test "control ack round-trip, nonce binding, and limit tightening checks" {
    const local = HandshakeConfig.for_network(.testnet);
    const local_nonce = [_]u8{0x31} ** 32;
    const remote_nonce = [_]u8{0x41} ** 32;
    const offered = cap_block_sync_regulated | cap_header_sync;
    const requested = ControlLimits{};
    const ack = ControlAck{
        .peer_nonce = remote_nonce,
        .remote_peer_nonce = local_nonce,
        .accepted_capabilities = cap_header_sync,
        .accepted_channels = 0,
        .accepted_limits = .{
            .max_frame_bytes = 512 * 1024,
            .max_message_bytes = 2 * 1024 * 1024,
            .max_open_streams = 256,
            .max_inbound_queue_depth = 512,
            .idle_timeout_millis = 60_000,
        },
    };

    var buf: [256]u8 = undefined;
    const encoded = try encode_control_ack(&buf, &ack);
    try testing.expectEqual(@as(usize, control_ack_fixed_bytes), encoded.len);
    const decoded = try decode_control_ack(encoded);
    try testing.expectEqualDeep(ack, decoded);
    try validate_control_ack(
        &decoded,
        protocol_version_current,
        local_nonce,
        remote_nonce,
        offered,
        &requested,
        &local,
    );

    var bad = decoded;
    bad.accepted_capabilities = cap_discovery;
    try testing.expectError(error.UnofferedCapability, validate_control_ack(
        &bad,
        protocol_version_current,
        local_nonce,
        remote_nonce,
        offered,
        &requested,
        &local,
    ));

    bad = decoded;
    bad.remote_peer_nonce[0] ^= 1;
    try testing.expectError(error.ControlNonceMismatch, validate_control_ack(
        &bad,
        protocol_version_current,
        local_nonce,
        remote_nonce,
        offered,
        &requested,
        &local,
    ));
}

test "control hello malformed wire fields, oversized caps, and upgraded path bindings" {
    // Oversized control payload (> 16 KiB) fails closed before parsing.
    const Static = struct {
        const over_len = max_control_payload_bytes + 1;
        var oversized: [over_len]u8 = [_]u8{0} ** over_len;
    };
    try testing.expectError(error.OversizedPayload, decode_control_hello(&Static.oversized));
    try testing.expectError(error.OversizedPayload, decode_control_ack(&Static.oversized));

    // Empty and oversized (> 128-byte) node IDs fail closed.
    var buf: [512]u8 = undefined;
    const too_long_id = [_]u8{0x55} ** (max_node_id_bytes + 1);
    const local = HandshakeConfig.for_network(.regtest);
    const upgraded_hello = ControlHello{
        .handshake_path = .upgraded,
        .role = .initiator,
        .network_id = .regtest,
        .chain_id = genesis_hash_regtest,
        .node_id = &.{ 0x01, 0x02, 0x03, 0x04 },
        .peer_nonce = [_]u8{0x12} ** 32,
        .initiator_upgrade_nonce = [_]u8{0x34} ** 32,
        .responder_upgrade_nonce = [_]u8{0x56} ** 32,
        .legacy_upgrade_transcript = [_]u8{0x78} ** 32,
    };
    var bad_id = upgraded_hello;
    bad_id.node_id = &.{};
    try testing.expectError(error.EmptyNodeId, encode_control_hello(&buf, &bad_id));
    bad_id.node_id = &too_long_id;
    try testing.expectError(error.OversizedPayload, encode_control_hello(&buf, &bad_id));

    // Upgraded handshake path binds exact nonces and transcript hash.
    const raw = try encode_control_hello(&buf, &upgraded_hello);
    const dec = try decode_control_hello(raw);
    const val = ControlValidation{
        .local = &local,
        .authenticated_remote_id = &.{ 0x01, 0x02, 0x03, 0x04 },
        .selected_zakura_protocol = protocol_version_current,
        .handshake_path = .upgraded,
        .remote_role = .initiator,
        .initiator_upgrade_nonce = [_]u8{0x34} ** 32,
        .responder_upgrade_nonce = [_]u8{0x56} ** 32,
        .legacy_upgrade_transcript = [_]u8{0x78} ** 32,
    };
    try validate_control_hello(&dec, &val);

    // Invalid wire enum values (path=2, role=3, network_id=5) fail decode.
    var mut: [256]u8 = undefined;
    @memcpy(mut[0..raw.len], raw);
    mut[12] = 2;
    try testing.expectError(error.InvalidHandshakePath, decode_control_hello(mut[0..raw.len]));
    mut[12] = 0;
    mut[13] = 3;
    try testing.expectError(error.InvalidRole, decode_control_hello(mut[0..raw.len]));
    mut[13] = 1;
    std.mem.writeInt(u32, mut[14..18], 5, .little);
    try testing.expectError(error.InvalidNetworkId, decode_control_hello(mut[0..raw.len]));
}
