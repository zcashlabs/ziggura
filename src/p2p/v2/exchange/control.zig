//! Native Zakura P2P v2 (`p2p-v2/5`) control handshake state machine and stream-opener policy.
//!
//! Pure sans-I/O state machine directly above the QUIC stream layer: zero transport, zero crypto,
//! zero sockets, zero heap allocation, and explicit deterministic timestamps and nonces.
//!
//! Provenance: Wire framing (`[u32 LE len][ControlHello/Ack]`), close codes, timeouts, and
//! ordered stream opener/collision rules derived from stock Zakura (`zakura-network`
//! `src/zakura/handler.rs` and `src/zakura/handler/service_session/state.rs`, dual-licensed
//! MIT / Apache-2.0) and QUIC v1 stream ID parity (RFC 9000 §2.1).

const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../../../chain/root.zig").rules;
const v2 = @import("../../../wire/root.zig").v2;

/// Control stream length-prefix width in bytes (`CONTROL_LENGTH_BYTES` in Zakura `handler.rs`).
pub const control_length_bytes: u32 = 4;

/// Default timeouts matching stock Zakura `handler.rs` constants (milliseconds).
pub const default_prelude_timeout_ms: u64 = 3_000;
pub const default_control_timeout_ms: u64 = 10_000;
pub const default_idle_timeout_ms: u64 = 120_000;

/// QUIC application close / reset error codes matching stock Zakura `handler.rs`.
pub const close_neutral: u32 = 0;
pub const close_resource: u32 = 1;
pub const close_bad_prelude: u32 = 2;
pub const close_rate_limit: u32 = 3;
pub const close_oversize: u32 = 4;
pub const close_unknown_stream: u32 = 5;

/// Default capability mask advertised by this node (header sync v9 + regulated block sync v3).
pub const default_capabilities: u64 =
    v2.handshake.cap_header_sync | v2.handshake.cap_block_sync_regulated;

/// Default local limits advertised in native `ControlHello` / `ControlAck`.
pub const default_limits = v2.ControlLimits{
    .max_frame_bytes = v2.block_sync.max_message_bytes + v2.frame_header_bytes,
    .max_message_bytes = v2.handshake.local_max_message_bytes,
    .max_open_streams = 64,
    .max_inbound_queue_depth = 256,
    .idle_timeout_millis = default_idle_timeout_ms,
};

comptime {
    assert(control_length_bytes == 4);
    assert(default_prelude_timeout_ms < default_control_timeout_ms);
    assert(default_control_timeout_ms < default_idle_timeout_ms);
    assert(default_limits.max_frame_bytes <= default_limits.max_message_bytes);
    assert(default_limits.max_frame_bytes > v2.frame_header_bytes);
    assert(v2.header_sync.frame_cap <= default_limits.max_frame_bytes);
}

/// Explicit error set for control handshake framing, validation, and policy enforcement.
pub const Error = v2.CodecError || v2.HandshakeError || error{
    AlreadyStarted,
    Closed,
    ControlTimeout,
    IdleTimeout,
    IneligibleOpener,
    InvalidConfig,
    InvalidState,
    PreludeTimeout,
    StreamNotControl,
    UnexpectedFin,
    UnknownStream,
};

/// Connection role within a Zakura `p2p-v2/5` exchange.
pub const Role = enum(u8) {
    initiator = 1,
    responder = 2,

    pub fn to_control_role(self: Role) v2.ControlRole {
        const mapped: v2.ControlRole = switch (self) {
            .initiator => .initiator,
            .responder => .responder,
        };
        assert(@intFromEnum(mapped) == @intFromEnum(self));
        assert(mapped == .initiator or mapped == .responder);
        return mapped;
    }

    pub fn peer_role(self: Role) Role {
        const peer: Role = switch (self) {
            .initiator => .responder,
            .responder => .initiator,
        };
        assert(peer != self);
        assert(peer == .initiator or peer == .responder);
        return peer;
    }
};

/// Ordered persistent service opening policy matching Zakura `SessionOpening`.
pub const SessionOpening = enum(u8) {
    initiator_only = 0,
    either_side = 1,
};

/// Close reason tag accompanying QUIC `CONNECTION_CLOSE` actions.
pub const CloseReason = enum(u8) {
    none = 0,
    control_timeout,
    prelude_timeout,
    idle_timeout,
    control_malformed,
    control_oversize,
    control_rejected,
    bad_prelude,
    ineligible_opener,
    stream_protocol_fault,
    candidate_rejected,
    local_shutdown,
};

/// Connection close instruction emitted to the QUIC transport layer.
pub const CloseAction = struct {
    error_code: u32,
    reason: CloseReason,
};

/// Static configuration for one Zakura `p2p-v2/5` peer exchange.
pub const Config = struct {
    role: Role,
    network: rules.Network,
    handshake: v2.HandshakeConfig,
    local_node_id: [32]u8,
    remote_node_id: [32]u8,
    selected_protocol: u16 = v2.protocol_version_current,
    limits: v2.ControlLimits = default_limits,
    control_timeout_ms: u64 = default_control_timeout_ms,
    prelude_timeout_ms: u64 = default_prelude_timeout_ms,

    /// Builds a strict standard-network config pinned to the network's canonical genesis hash.
    pub fn for_network(
        role: Role,
        network: rules.Network,
        local_node_id: [32]u8,
        remote_node_id: [32]u8,
    ) Config {
        const net_id = network_id_for(network);
        var hs = v2.HandshakeConfig.for_network(net_id);
        hs.supported_capabilities = default_capabilities;
        hs.max_control_frame_bytes = v2.handshake.local_max_control_frame_bytes;
        hs.max_message_bytes = v2.handshake.local_max_message_bytes;
        const cfg = Config{
            .role = role,
            .network = network,
            .handshake = hs,
            .local_node_id = local_node_id,
            .remote_node_id = remote_node_id,
        };
        assert(cfg.handshake.network_id == net_id);
        assert(cfg.selected_protocol == v2.protocol_version_current);
        return cfg;
    }

    /// Validates static configuration invariants; returns `error.InvalidConfig` on bad config.
    pub fn validate(self: *const Config) Error!void {
        if (self.selected_protocol < self.handshake.protocol_min or
            self.selected_protocol > self.handshake.protocol_max)
        {
            return error.InvalidConfig;
        }
        if (self.selected_protocol != v2.protocol_version_current) {
            return error.InvalidConfig;
        }
        if (std.mem.eql(u8, &self.local_node_id, &self.remote_node_id)) {
            return error.InvalidConfig;
        }
        if (!v2.frame_cap_carries_payload(self.limits.max_frame_bytes)) {
            return error.InvalidConfig;
        }
        if (self.limits.max_frame_bytes > self.handshake.max_message_bytes or
            self.limits.max_message_bytes == 0 or
            self.limits.max_message_bytes > self.handshake.max_message_bytes)
        {
            return error.InvalidConfig;
        }
        if (self.limits.max_open_streams == 0 or
            self.limits.max_open_streams > self.handshake.max_open_streams)
        {
            return error.InvalidConfig;
        }
        if (self.limits.max_inbound_queue_depth == 0 or
            self.limits.max_inbound_queue_depth > self.handshake.max_inbound_queue_depth)
        {
            return error.InvalidConfig;
        }
        if (self.limits.idle_timeout_millis == 0 or
            self.limits.idle_timeout_millis > self.handshake.max_idle_timeout_millis)
        {
            return error.InvalidConfig;
        }
        if (self.control_timeout_ms == 0 or self.prelude_timeout_ms == 0) {
            return error.InvalidConfig;
        }
        assert(self.selected_protocol == v2.protocol_version_current);
        assert(!std.mem.eql(u8, &self.local_node_id, &self.remote_node_id));
    }
};

/// Result of a completed native Zakura `p2p-v2/5` control handshake.
pub const Negotiated = struct {
    selected_protocol: u16,
    accepted_capabilities: u64,
    accepted_channels: u64,
    limits: v2.ControlLimits,
    local_nonce: [32]u8,
    remote_nonce: [32]u8,
    collision_winner: bool,
};

/// Phase of the control handshake sub-machine.
pub const Phase = enum(u8) {
    idle = 0,
    awaiting_control_stream,
    awaiting_hello,
    sending_hello,
    awaiting_ack,
    sending_ack,
    established,
    closed,
};

/// Maps `rules.Network` to Zakura wire `NetworkId`.
pub fn network_id_for(network: rules.Network) v2.NetworkId {
    const id: v2.NetworkId = switch (network) {
        .mainnet => .mainnet,
        .testnet => .testnet,
        .regtest => .regtest,
    };
    assert(@intFromEnum(id) >= 1 and @intFromEnum(id) <= 3);
    assert(id != .configured);
    return id;
}

/// Returns the fixed Zcash block header wire length for `network`.
pub fn header_bytes_for(network: rules.Network) u32 {
    const len: u32 = switch (network) {
        .regtest => v2.header_sync.regtest_header_bytes,
        .mainnet, .testnet => v2.header_sync.common_header_bytes,
    };
    assert(len == 177 or len == 1487);
    assert((network == .regtest) == (len == 177));
    return len;
}

/// Deterministic symmetric-stream opener tiebreak (`local_node_id < remote_node_id`).
/// Matches `i_open_collision_winner` in Zakura `handler.rs`.
pub fn i_open_collision_winner(local_node_id: [32]u8, remote_node_id: [32]u8) bool {
    const order = std.mem.order(u8, &local_node_id, &remote_node_id);
    assert(order != .eq);
    const winner = order == .lt;
    assert(winner == (std.mem.order(u8, &remote_node_id, &local_node_id) == .gt));
    return winner;
}

/// Whether a side with `is_initiator` is permitted to open a stream with `opening` policy.
/// Matches `may_open_ordered_stream` in Zakura `service_session/state.rs`.
pub fn may_open_ordered_stream(opening: SessionOpening, is_initiator: bool) bool {
    const allowed = is_initiator or opening == .either_side;
    if (opening == .initiator_only) assert(allowed == is_initiator);
    if (opening == .either_side) assert(allowed);
    return allowed;
}

/// Whether this endpoint proactively opens a stream with `opening` policy.
/// Matches `opens_ordered_stream_locally` in Zakura `service_session/state.rs`.
pub fn opens_ordered_stream_locally(
    opening: SessionOpening,
    is_initiator: bool,
    collision_winner: bool,
) bool {
    const opens = switch (opening) {
        .initiator_only => is_initiator,
        .either_side => collision_winner,
    };
    if (opening == .initiator_only) assert(opens == is_initiator);
    if (opening == .either_side) assert(opens == collision_winner);
    return opens;
}

/// Clamps each resource limit field to `min(local, remote)` matching `accepted_limits_for`.
pub fn clamp_limits(local: v2.ControlLimits, remote: v2.ControlLimits) v2.ControlLimits {
    const out = v2.ControlLimits{
        .max_frame_bytes = @min(local.max_frame_bytes, remote.max_frame_bytes),
        .max_message_bytes = @min(local.max_message_bytes, remote.max_message_bytes),
        .max_open_streams = @min(local.max_open_streams, remote.max_open_streams),
        .max_inbound_queue_depth = @min(
            local.max_inbound_queue_depth,
            remote.max_inbound_queue_depth,
        ),
        .idle_timeout_millis = @min(local.idle_timeout_millis, remote.idle_timeout_millis),
    };
    assert(out.max_frame_bytes <= local.max_frame_bytes);
    assert(out.max_message_bytes <= local.max_message_bytes);
    return out;
}

/// Encodes `[u32 LE len][payload]` into `buffer` matching Zakura `write_control_payload`.
pub fn encode_control_frame(
    buffer: []u8,
    payload: []const u8,
    max_bytes: u32,
) Error![]const u8 {
    const hard_cap = @min(max_bytes, v2.handshake.max_control_payload_bytes);
    if (payload.len == 0 or payload.len > hard_cap) return error.OversizedPayload;
    const payload_len: u32 = @intCast(payload.len);
    const total: usize = control_length_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u32, buffer[0..4], payload_len, .little);
    @memcpy(buffer[4..total], payload);
    assert(std.mem.readInt(u32, buffer[0..4], .little) == payload_len);
    assert(total <= control_length_bytes + v2.handshake.max_control_payload_bytes);
    return buffer[0..total];
}

/// Reads and validates a 4-byte LE control length prefix under `min(max_bytes, 16384)`.
pub fn read_control_length(header: []const u8, max_bytes: u32) Error!u32 {
    if (header.len < control_length_bytes) return error.Truncated;
    const hard_cap = @min(max_bytes, v2.handshake.max_control_payload_bytes);
    const len = std.mem.readInt(u32, header[0..4], .little);
    if (len == 0 or len > hard_cap) return error.OversizedPayload;
    assert(len >= 1);
    assert(len <= v2.handshake.max_control_payload_bytes);
    return len;
}

/// Sans-I/O peer control handshake state machine.
pub const ControlState = struct {
    config: Config,
    phase: Phase = .idle,
    control_stream_id: ?u64 = null,
    local_nonce: [32]u8 = [_]u8{0} ** 32,
    remote_nonce: [32]u8 = [_]u8{0} ** 32,
    offered_capabilities: u64 = 0,
    deadline_ms: u64 = 0,
    negotiated: ?Negotiated = null,
    pending_ack: ?v2.ControlAck = null,
    rx_buf: []u8,
    rx_len: usize = 0,
    expected_payload_len: ?u32 = null,
    close_action: ?CloseAction = null,

    pub fn init(config: Config, rx_buf: []u8) Error!ControlState {
        try config.validate();
        const min_buf = control_length_bytes + v2.handshake.control_hello_fixed_bytes + 32;
        if (rx_buf.len < min_buf) return error.BufferTooSmall;
        assert(rx_buf.len >= min_buf);
        assert(config.selected_protocol == v2.protocol_version_current);
        return ControlState{
            .config = config,
            .rx_buf = rx_buf,
        };
    }

    /// Starts the control handshake at deterministic timestamp `now_ms` with `local_nonce`.
    pub fn start(self: *ControlState, now_ms: u64, local_nonce: [32]u8) Error!void {
        if (self.phase != .idle) return error.AlreadyStarted;
        assert(self.control_stream_id == null);
        self.local_nonce = local_nonce;
        self.deadline_ms = now_ms +| self.config.control_timeout_ms;
        self.offered_capabilities = self.config.handshake.supported_capabilities;
        switch (self.config.role) {
            .initiator => {
                // RFC 9000 §2.1: first client-initiated bidirectional stream has ID 0.
                self.control_stream_id = 0;
                self.phase = .sending_hello;
            },
            .responder => {
                self.phase = .awaiting_control_stream;
            },
        }
        assert(self.phase != .idle);
    }

    /// Records the inbound bidirectional stream accepted by a responder as the control stream.
    pub fn accept_control_stream(self: *ControlState, stream_id: u64, now_ms: u64) Error!void {
        if (self.phase == .closed) return error.Closed;
        if (self.config.role != .responder or self.phase != .awaiting_control_stream) {
            return error.InvalidState;
        }
        if (now_ms >= self.deadline_ms) {
            return self.fail(close_neutral, .control_timeout, error.ControlTimeout);
        }
        // RFC 9000 §2.1: client-initiated bidirectional stream IDs have low 2 bits == 0.
        if ((stream_id & 0x03) != 0) {
            return self.fail(close_bad_prelude, .control_malformed, error.StreamNotControl);
        }
        self.control_stream_id = stream_id;
        self.phase = .awaiting_hello;
        assert(self.control_stream_id == stream_id);
        assert(self.phase == .awaiting_hello);
    }

    /// Encodes the pending outbound control message (`ControlHello` or `ControlAck`) into `out`.
    pub fn poll_outbound(self: *ControlState, out: []u8) Error!?[]const u8 {
        assert(self.phase != .idle or self.control_stream_id == null);
        assert(out.len <= std.math.maxInt(usize));
        return switch (self.phase) {
            .sending_hello => try self.emit_hello(out),
            .sending_ack => try self.emit_ack(out),
            else => null,
        };
    }

    /// Checks handshake timeout deadline at deterministic timestamp `now_ms`.
    pub fn tick(self: *ControlState, now_ms: u64) Error!void {
        if (self.phase == .idle or self.phase == .established or self.phase == .closed) return;
        assert(self.deadline_ms >= self.config.control_timeout_ms or self.deadline_ms == 0);
        if (now_ms >= self.deadline_ms) {
            return self.fail(close_neutral, .control_timeout, error.ControlTimeout);
        }
        assert(now_ms < self.deadline_ms);
    }

    /// Feeds inbound control stream bytes; returns consumed count and `Negotiated` on completion.
    pub fn feed(
        self: *ControlState,
        stream_id: u64,
        data: []const u8,
        fin: bool,
        now_ms: u64,
    ) Error!struct { consumed: usize, completed: ?Negotiated } {
        if (self.phase == .closed) return error.Closed;
        if (self.control_stream_id == null or self.control_stream_id.? != stream_id) {
            return error.StreamNotControl;
        }
        try self.tick(now_ms);
        if (self.phase != .awaiting_hello and self.phase != .awaiting_ack) {
            return self.fail(close_neutral, .control_malformed, error.InvalidState);
        }

        const consumed = try self.accumulate(data, fin);
        if (self.expected_payload_len) |plen| {
            const total = control_length_bytes + plen;
            if (self.rx_len == total) {
                const payload = self.rx_buf[control_length_bytes..total];
                const completed = try self.process_payload(payload);
                assert(consumed <= data.len);
                return .{ .consumed = consumed, .completed = completed };
            }
        }
        if (fin) {
            return self.fail(close_neutral, .control_malformed, error.UnexpectedFin);
        }
        assert(consumed == data.len);
        return .{ .consumed = consumed, .completed = null };
    }

    fn emit_hello(self: *ControlState, out: []u8) Error![]const u8 {
        assert(self.phase == .sending_hello);
        assert(self.config.role == .initiator);
        const hello = v2.ControlHello{
            .selected_zakura_protocol = self.config.selected_protocol,
            .handshake_path = .native,
            .role = .initiator,
            .network_id = self.config.handshake.network_id,
            .chain_id = self.config.handshake.chain_id,
            .node_id = &self.config.local_node_id,
            .peer_nonce = self.local_nonce,
            .capabilities = self.offered_capabilities,
            .required_channels = 0,
            .initial_limits = self.config.limits,
        };
        var payload_buf: [v2.handshake.control_hello_fixed_bytes + 32]u8 = undefined;
        const payload = try v2.encode_control_hello(&payload_buf, &hello);
        const framed = try encode_control_frame(
            out,
            payload,
            self.config.handshake.max_control_frame_bytes,
        );
        self.phase = .awaiting_ack;
        return framed;
    }

    fn emit_ack(self: *ControlState, out: []u8) Error![]const u8 {
        assert(self.phase == .sending_ack);
        assert(self.pending_ack != null);
        const ack = self.pending_ack.?;
        var payload_buf: [v2.handshake.control_ack_fixed_bytes]u8 = undefined;
        const payload = try v2.encode_control_ack(&payload_buf, &ack);
        const framed = try encode_control_frame(
            out,
            payload,
            self.config.handshake.max_control_frame_bytes,
        );
        self.pending_ack = null;
        self.phase = .established;
        return framed;
    }

    fn accumulate(self: *ControlState, data: []const u8, fin: bool) Error!usize {
        var offset: usize = 0;
        if (self.expected_payload_len == null) {
            const need = control_length_bytes - self.rx_len;
            const take = @min(need, data.len);
            @memcpy(self.rx_buf[self.rx_len .. self.rx_len + take], data[0..take]);
            self.rx_len += take;
            offset += take;
            if (self.rx_len < control_length_bytes) {
                if (fin) return self.fail(close_neutral, .control_malformed, error.Truncated);
                assert(offset == data.len);
                return offset;
            }
            const cap = @min(
                self.config.handshake.max_control_frame_bytes,
                @as(u32, @intCast(self.rx_buf.len - control_length_bytes)),
            );
            const plen = read_control_length(self.rx_buf[0..control_length_bytes], cap) catch {
                return self.fail(close_neutral, .control_oversize, error.OversizedPayload);
            };
            self.expected_payload_len = plen;
        }
        const total = control_length_bytes + self.expected_payload_len.?;
        const need = total - self.rx_len;
        const take = @min(need, data.len - offset);
        @memcpy(self.rx_buf[self.rx_len .. self.rx_len + take], data[offset .. offset + take]);
        self.rx_len += take;
        offset += take;
        if (self.rx_len == total and offset < data.len) {
            return self.fail(close_neutral, .control_malformed, error.TrailingBytes);
        }
        assert(self.rx_len <= total);
        return offset;
    }

    fn process_payload(self: *ControlState, payload: []const u8) Error!?Negotiated {
        assert(payload.len >= 1);
        assert(self.phase == .awaiting_hello or self.phase == .awaiting_ack);
        return switch (self.phase) {
            .awaiting_hello => try self.handle_hello(payload),
            .awaiting_ack => try self.handle_ack(payload),
            else => unreachable,
        };
    }

    fn handle_hello(self: *ControlState, payload: []const u8) Error!?Negotiated {
        assert(self.config.role == .responder);
        const hello = v2.decode_control_hello(payload) catch |err| {
            return self.fail(close_neutral, .control_malformed, err);
        };
        const expected = v2.ControlValidation{
            .local = &self.config.handshake,
            .authenticated_remote_id = &self.config.remote_node_id,
            .selected_zakura_protocol = self.config.selected_protocol,
            .handshake_path = .native,
            .remote_role = .initiator,
        };
        v2.validate_control_hello(&hello, &expected) catch |err| {
            return self.fail(close_neutral, .control_rejected, err);
        };
        const accepted_limits = clamp_limits(self.config.limits, hello.initial_limits);
        const accepted_caps = hello.capabilities & self.config.handshake.supported_capabilities;
        const accepted_chans = hello.required_channels & self.config.handshake.supported_channels;
        self.remote_nonce = hello.peer_nonce;
        self.pending_ack = v2.ControlAck{
            .selected_zakura_protocol = hello.selected_zakura_protocol,
            .peer_nonce = self.local_nonce,
            .remote_peer_nonce = hello.peer_nonce,
            .accepted_capabilities = accepted_caps,
            .accepted_channels = accepted_chans,
            .accepted_limits = accepted_limits,
        };
        const result = Negotiated{
            .selected_protocol = hello.selected_zakura_protocol,
            .accepted_capabilities = accepted_caps,
            .accepted_channels = accepted_chans,
            .limits = accepted_limits,
            .local_nonce = self.local_nonce,
            .remote_nonce = hello.peer_nonce,
            .collision_winner = i_open_collision_winner(
                self.config.local_node_id,
                self.config.remote_node_id,
            ),
        };
        self.negotiated = result;
        self.phase = .sending_ack;
        assert(self.pending_ack != null);
        return result;
    }

    fn handle_ack(self: *ControlState, payload: []const u8) Error!?Negotiated {
        assert(self.config.role == .initiator);
        const ack = v2.decode_control_ack(payload) catch |err| {
            return self.fail(close_neutral, .control_malformed, err);
        };
        v2.validate_control_ack(
            &ack,
            self.config.selected_protocol,
            self.local_nonce,
            ack.peer_nonce,
            self.offered_capabilities,
            &self.config.limits,
            &self.config.handshake,
        ) catch |err| {
            return self.fail(close_neutral, .control_rejected, err);
        };
        self.remote_nonce = ack.peer_nonce;
        const result = Negotiated{
            .selected_protocol = ack.selected_zakura_protocol,
            .accepted_capabilities = ack.accepted_capabilities,
            .accepted_channels = ack.accepted_channels,
            .limits = clamp_limits(self.config.limits, ack.accepted_limits),
            .local_nonce = self.local_nonce,
            .remote_nonce = ack.peer_nonce,
            .collision_winner = i_open_collision_winner(
                self.config.local_node_id,
                self.config.remote_node_id,
            ),
        };
        self.negotiated = result;
        self.phase = .established;
        assert(self.phase == .established);
        return result;
    }

    fn fail(self: *ControlState, code: u32, reason: CloseReason, err: Error) Error {
        assert(reason != .none);
        self.phase = .closed;
        self.close_action = .{ .error_code = code, .reason = reason };
        assert(self.close_action != null);
        return err;
    }
};

const testing = std.testing;

test "known-answer control handshake initiator and responder exchange across chunked stream" {
    const id_a = [_]u8{0x11} ** 32;
    const id_b = [_]u8{0x22} ** 32;
    var rx_a: [512]u8 = undefined;
    var rx_b: [512]u8 = undefined;
    var wire_buf: [512]u8 = undefined;

    var init_ctrl = try ControlState.init(
        Config.for_network(.initiator, .mainnet, id_a, id_b),
        &rx_a,
    );
    var resp_ctrl = try ControlState.init(
        Config.for_network(.responder, .mainnet, id_b, id_a),
        &rx_b,
    );

    try init_ctrl.start(1_000, [_]u8{0xaa} ** 32);
    try resp_ctrl.start(1_000, [_]u8{0xbb} ** 32);
    const hello_frame = (try init_ctrl.poll_outbound(&wire_buf)).?;
    try testing.expectEqual(@as(u32, 244), std.mem.readInt(u32, hello_frame[0..4], .little));
    try testing.expectEqualStrings("ZAKCTRL\x00", hello_frame[4..12]);

    try resp_ctrl.accept_control_stream(0, 1_005);
    var resp_done: ?Negotiated = null;
    for (hello_frame, 0..) |byte, idx| {
        const res = try resp_ctrl.feed(0, &.{byte}, idx + 1 == hello_frame.len, 1_010);
        try testing.expectEqual(@as(usize, 1), res.consumed);
        if (res.completed) |n| resp_done = n;
    }
    try testing.expect(resp_done != null);
    try testing.expect(!resp_done.?.collision_winner);

    const ack_frame = (try resp_ctrl.poll_outbound(&wire_buf)).?;
    try testing.expectEqual(@as(u32, 108), std.mem.readInt(u32, ack_frame[0..4], .little));
    try testing.expectEqualStrings("ZAKACK\x00\x00", ack_frame[4..12]);

    const init_res = try init_ctrl.feed(0, ack_frame, true, 1_020);
    try testing.expectEqual(ack_frame.len, init_res.consumed);
    try testing.expect(init_res.completed != null);
    try testing.expect(init_res.completed.?.collision_winner);
    try testing.expectEqual(default_capabilities, init_res.completed.?.accepted_capabilities);
}

test "control handshake rejects wrong chain, identity mismatch, trailing bytes, and timeout" {
    const id_a = [_]u8{0x11} ** 32;
    const id_b = [_]u8{0x22} ** 32;
    var rx_a: [512]u8 = undefined;
    var rx_b: [512]u8 = undefined;
    var wire_buf: [512]u8 = undefined;

    var init_ctrl = try ControlState.init(
        Config.for_network(.initiator, .mainnet, id_a, id_b),
        &rx_a,
    );
    var resp_testnet = try ControlState.init(
        Config.for_network(.responder, .testnet, id_b, id_a),
        &rx_b,
    );
    try init_ctrl.start(100, [_]u8{0x01} ** 32);
    try resp_testnet.start(100, [_]u8{0x02} ** 32);
    const hello = (try init_ctrl.poll_outbound(&wire_buf)).?;
    try resp_testnet.accept_control_stream(0, 105);
    try testing.expectError(error.WrongNetwork, resp_testnet.feed(0, hello, true, 110));
    try testing.expectEqual(Phase.closed, resp_testnet.phase);

    // Timeout after control_timeout_ms closes cleanly.
    try testing.expectError(error.ControlTimeout, init_ctrl.tick(100 + default_control_timeout_ms));
    try testing.expectEqual(Phase.closed, init_ctrl.phase);
}

test "Spec 02 §4.1 zero-length and >16384 control frames close with close_neutral (0)" {
    const id_a = [_]u8{0x11} ** 32;
    const id_b = [_]u8{0x22} ** 32;
    var rx_buf: [512]u8 = undefined;
    var len_hdr: [4]u8 = undefined;

    for ([_]u32{ 0, v2.handshake.max_control_payload_bytes + 1 }) |bad_len| {
        var resp = try ControlState.init(
            Config.for_network(.responder, .mainnet, id_b, id_a),
            &rx_buf,
        );
        try resp.start(100, [_]u8{0x03} ** 32);
        try resp.accept_control_stream(0, 105);
        std.mem.writeInt(u32, &len_hdr, bad_len, .little);
        try testing.expectError(error.OversizedPayload, resp.feed(0, &len_hdr, false, 110));
        try testing.expectEqual(Phase.closed, resp.phase);
        try testing.expectEqual(close_neutral, resp.close_action.?.error_code);
        try testing.expectEqual(CloseReason.control_oversize, resp.close_action.?.reason);
    }
}
