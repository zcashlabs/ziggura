//! Deterministic QUIC version 1 transport parameter encoder, decoder, and handshake
//! validator (RFC 9000 Sections 7.3, 7.4, 10.1, and 18).
//!
//! Provenance:
//! - Parameter IDs, default values, range rules, and the 50-byte ClientHello transport
//!   parameters test vector are from IETF RFC 9000 and RFC 9001 Appendix A.2 (May 2021),
//!   published under the IETF Trust Legal Provisions / Simplified BSD License.
//! - Extension IDs `max_datagram_frame_size` (0x20) and `grease_quic_bit` (0x2ab2) follow
//!   IETF RFC 9221 and RFC 9287.
//! - Zakura preset defaults match `zakura-quic/src/config.rs` (quinn-proto / Iroh profile).
//! - Zero heap allocation, zero I/O, explicit error sets, TigerStyle bounds and invariants.

const std = @import("std");
const assert = std.debug.assert;
const varint = @import("wire/varint.zig");

/// RFC 9000 Section 18.2 transport parameter identifiers and standard extensions.
pub const id_original_destination_cid: u64 = 0x00;
pub const id_max_idle_timeout: u64 = 0x01;
pub const id_stateless_reset_token: u64 = 0x02;
pub const id_max_udp_payload_size: u64 = 0x03;
pub const id_initial_max_data: u64 = 0x04;
pub const id_initial_max_stream_data_bidi_local: u64 = 0x05;
pub const id_initial_max_stream_data_bidi_remote: u64 = 0x06;
pub const id_initial_max_stream_data_uni: u64 = 0x07;
pub const id_initial_max_streams_bidi: u64 = 0x08;
pub const id_initial_max_streams_uni: u64 = 0x09;
pub const id_ack_delay_exponent: u64 = 0x0a;
pub const id_max_ack_delay: u64 = 0x0b;
pub const id_disable_active_migration: u64 = 0x0c;
pub const id_preferred_address: u64 = 0x0d;
pub const id_active_connection_id_limit: u64 = 0x0e;
pub const id_initial_source_cid: u64 = 0x0f;
pub const id_retry_source_cid: u64 = 0x10;
pub const id_max_datagram_frame_size: u64 = 0x20;
pub const id_grease_quic_bit: u64 = 0x2ab2;

/// RFC 9000 Section 18.2 protocol defaults and hard bounds.
pub const max_cid_bytes: u8 = 20;
pub const stateless_reset_token_bytes: u32 = 16;
pub const min_udp_payload_size: u64 = 1_200;
pub const default_max_udp_payload_size: u64 = 65_527;
pub const default_ack_delay_exponent: u64 = 3;
pub const max_ack_delay_exponent: u64 = 20;
pub const default_max_ack_delay_ms: u64 = 25;
pub const max_ack_delay_limit_ms: u64 = 16_384;
pub const default_active_cid_limit: u64 = 2;
pub const min_active_cid_limit: u64 = 2;
pub const max_streams_limit: u64 = @as(u64, 1) << 60;
pub const max_unknown_parameters: u32 = 32;
pub const max_encoded_bytes: u32 = 1024;

/// Zakura / quinn-proto default transport profile (`zakura-quic/src/config.rs`).
pub const zakura_idle_timeout_ms: u64 = 150_000;
pub const zakura_receive_window_bytes: u64 = 32 * 1024 * 1024;
pub const zakura_stream_receive_window_bytes: u64 = 16 * 1024 * 1024;
pub const zakura_max_bidi_streams: u64 = 1_024;

comptime {
    assert(min_udp_payload_size == 1_200);
    assert(default_max_udp_payload_size == 65_527);
    assert(max_ack_delay_limit_ms == (@as(u64, 1) << 14));
    assert(max_streams_limit == 0x1000_0000_0000_0000);
    assert(zakura_stream_receive_window_bytes <= zakura_receive_window_bytes);
}

/// Explicit error set for QUIC v1 transport parameter encoding, decoding, and validation.
pub const Error = error{
    BufferTooSmall,
    DuplicateParameter,
    InitialSourceCidMismatch,
    InvalidAckDelayExponent,
    InvalidActiveCidLimit,
    InvalidCidLength,
    InvalidMaxAckDelay,
    InvalidMaxUdpPayloadSize,
    InvalidParameterLength,
    MaxStreamsOverflow,
    MissingInitialSourceCid,
    MissingOriginalDestinationCid,
    MissingRetrySourceCid,
    OriginalDestinationCidMismatch,
    RetrySourceCidMismatch,
    ServerOnlyParameter,
    TooManyUnknownParameters,
    Truncated,
    UnexpectedRetrySourceCid,
    VarIntOverflow,
};

/// Peer role sending or receiving a transport parameters extension.
pub const Role = enum(u8) {
    client = 0,
    server = 1,
};

/// Bounded value-owned Connection ID (`0..=20` bytes) for transport parameter structs.
pub const ConnectionId = struct {
    len: u8 = 0,
    bytes: [max_cid_bytes]u8 = [_]u8{0} ** max_cid_bytes,

    pub fn from_slice(src: []const u8) Error!ConnectionId {
        if (src.len > max_cid_bytes) return error.InvalidCidLength;
        var cid = ConnectionId{ .len = @intCast(src.len) };
        if (src.len > 0) @memcpy(cid.bytes[0..src.len], src);
        assert(cid.len == src.len);
        assert(cid.len <= max_cid_bytes);
        return cid;
    }

    pub fn slice(self: *const ConnectionId) []const u8 {
        assert(self.len <= max_cid_bytes);
        const out = self.bytes[0..self.len];
        assert(out.len == self.len);
        return out;
    }

    pub fn eql_slice(self: *const ConnectionId, other: []const u8) bool {
        assert(self.len <= max_cid_bytes);
        const eq = std.mem.eql(u8, self.slice(), other);
        if (eq) assert(self.len == other.len);
        return eq;
    }
};

/// Server `preferred_address` transport parameter (RFC 9000 Section 18.2, ID `0x0d`).
pub const PreferredAddress = struct {
    ipv4_address: [4]u8,
    ipv4_port: u16,
    ipv6_address: [16]u8,
    ipv6_port: u16,
    connection_id: ConnectionId,
    stateless_reset_token: [stateless_reset_token_bytes]u8,
};

/// Decoded or locally configured QUIC v1 transport parameters.
pub const TransportParameters = struct {
    original_destination_cid: ?ConnectionId = null,
    max_idle_timeout_ms: u64 = 0,
    stateless_reset_token: ?[stateless_reset_token_bytes]u8 = null,
    max_udp_payload_size: u64 = default_max_udp_payload_size,
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    ack_delay_exponent: u64 = default_ack_delay_exponent,
    max_ack_delay_ms: u64 = default_max_ack_delay_ms,
    disable_active_migration: bool = false,
    preferred_address: ?PreferredAddress = null,
    active_connection_id_limit: u64 = default_active_cid_limit,
    initial_source_cid: ?ConnectionId = null,
    retry_source_cid: ?ConnectionId = null,
    max_datagram_frame_size: ?u64 = null,
    grease_quic_bit: bool = false,
    unknown_parameter_count: u32 = 0,
};

/// Expected Connection IDs from the packet layer used to authenticate peer parameters (§7.3).
pub const CidExpectation = struct {
    initial_source_cid: []const u8,
    original_destination_cid: ?[]const u8 = null,
    retry_source_cid: ?[]const u8 = null,
};

/// Effective connection parameters derived from validated local and remote parameters.
pub const NegotiatedParameters = struct {
    effective_idle_timeout_ms: u64,
    max_udp_payload_size: u64,
    send_max_data: u64,
    send_max_stream_data_bidi_local: u64,
    send_max_stream_data_bidi_remote: u64,
    send_max_stream_data_uni: u64,
    send_max_streams_bidi: u64,
    send_max_streams_uni: u64,
    peer_ack_delay_exponent: u64,
    peer_max_ack_delay_ms: u64,
    disable_active_migration: bool,
    peer_active_cid_limit: u64,
    peer_max_datagram_frame_size: ?u64,
    peer_grease_quic_bit: bool,
};

/// Builds a Zakura / quinn-proto compatible `TransportParameters` profile for `role`.
pub fn zakura_default(
    role: Role,
    initial_scid: []const u8,
    original_dcid: ?[]const u8,
    max_bidi_streams: u32,
) Error!TransportParameters {
    const scid = try ConnectionId.from_slice(initial_scid);
    const odcid: ?ConnectionId = switch (role) {
        .client => blk: {
            if (original_dcid != null) return error.ServerOnlyParameter;
            break :blk null;
        },
        .server => blk: {
            const raw = original_dcid orelse return error.MissingOriginalDestinationCid;
            break :blk try ConnectionId.from_slice(raw);
        },
    };
    const params = TransportParameters{
        .original_destination_cid = odcid,
        .max_idle_timeout_ms = zakura_idle_timeout_ms,
        .max_udp_payload_size = default_max_udp_payload_size,
        .initial_max_data = zakura_receive_window_bytes,
        .initial_max_stream_data_bidi_local = zakura_stream_receive_window_bytes,
        .initial_max_stream_data_bidi_remote = zakura_stream_receive_window_bytes,
        .initial_max_stream_data_uni = zakura_stream_receive_window_bytes,
        .initial_max_streams_bidi = max_bidi_streams,
        .initial_max_streams_uni = 0,
        .ack_delay_exponent = default_ack_delay_exponent,
        .max_ack_delay_ms = default_max_ack_delay_ms,
        .disable_active_migration = false,
        .active_connection_id_limit = default_active_cid_limit,
        .initial_source_cid = scid,
        .max_datagram_frame_size = null,
        .grease_quic_bit = false,
    };
    try validate_structure(&params, role);
    assert(params.initial_source_cid != null);
    assert(params.initial_max_data == zakura_receive_window_bytes);
    return params;
}

/// Validates parameter value ranges and role restrictions (RFC 9000 Sections 7.4 and 18.2).
pub fn validate_structure(params: *const TransportParameters, role: Role) Error!void {
    if (params.max_idle_timeout_ms > varint.varint_max) return error.VarIntOverflow;
    if (params.max_udp_payload_size < min_udp_payload_size) return error.InvalidMaxUdpPayloadSize;
    if (params.max_udp_payload_size > varint.varint_max) return error.VarIntOverflow;
    if (params.initial_max_data > varint.varint_max) return error.VarIntOverflow;
    if (params.initial_max_stream_data_bidi_local > varint.varint_max) return error.VarIntOverflow;
    if (params.initial_max_stream_data_bidi_remote > varint.varint_max) return error.VarIntOverflow;
    if (params.initial_max_stream_data_uni > varint.varint_max) return error.VarIntOverflow;
    if (params.initial_max_streams_bidi > max_streams_limit) return error.MaxStreamsOverflow;
    if (params.initial_max_streams_uni > max_streams_limit) return error.MaxStreamsOverflow;
    if (params.ack_delay_exponent > max_ack_delay_exponent) return error.InvalidAckDelayExponent;
    if (params.max_ack_delay_ms >= max_ack_delay_limit_ms) return error.InvalidMaxAckDelay;
    if (params.active_connection_id_limit < min_active_cid_limit) {
        return error.InvalidActiveCidLimit;
    }
    if (params.active_connection_id_limit > varint.varint_max) return error.VarIntOverflow;
    if (params.max_datagram_frame_size) |dg| {
        if (dg > varint.varint_max) return error.VarIntOverflow;
    }
    if (params.preferred_address) |pa| {
        if (pa.connection_id.len == 0 or pa.connection_id.len > max_cid_bytes) {
            return error.InvalidCidLength;
        }
    }
    if (role == .client) {
        if (params.original_destination_cid != null or
            params.stateless_reset_token != null or
            params.preferred_address != null or
            params.retry_source_cid != null)
        {
            return error.ServerOnlyParameter;
        }
    }
    assert(params.max_udp_payload_size >= min_udp_payload_size);
    assert(params.active_connection_id_limit >= min_active_cid_limit);
}

/// Validates peer transport parameters against role rules and expected CIDs (RFC 9000 §7.3).
pub fn validate_peer_parameters(
    peer_role: Role,
    params: *const TransportParameters,
    expected: *const CidExpectation,
) Error!void {
    try validate_structure(params, peer_role);

    const iscid = params.initial_source_cid orelse return error.MissingInitialSourceCid;
    if (!iscid.eql_slice(expected.initial_source_cid)) return error.InitialSourceCidMismatch;

    if (peer_role == .server) {
        const exp_odcid = expected.original_destination_cid orelse {
            return error.MissingOriginalDestinationCid;
        };
        const odcid = params.original_destination_cid orelse {
            return error.MissingOriginalDestinationCid;
        };
        if (!odcid.eql_slice(exp_odcid)) return error.OriginalDestinationCidMismatch;

        if (expected.retry_source_cid) |exp_rscid| {
            const rscid = params.retry_source_cid orelse return error.MissingRetrySourceCid;
            if (!rscid.eql_slice(exp_rscid)) return error.RetrySourceCidMismatch;
        } else if (params.retry_source_cid != null) {
            return error.UnexpectedRetrySourceCid;
        }
    }

    assert(iscid.eql_slice(expected.initial_source_cid));
    assert(params.max_ack_delay_ms < max_ack_delay_limit_ms);
}

/// Computes effective negotiated connection parameters from validated local and remote settings.
pub fn negotiate(
    local: *const TransportParameters,
    local_role: Role,
    remote: *const TransportParameters,
    remote_role: Role,
) Error!NegotiatedParameters {
    assert(local_role != remote_role);
    try validate_structure(local, local_role);
    try validate_structure(remote, remote_role);

    const idle: u64 = if (local.max_idle_timeout_ms == 0)
        remote.max_idle_timeout_ms
    else if (remote.max_idle_timeout_ms == 0)
        local.max_idle_timeout_ms
    else
        @min(local.max_idle_timeout_ms, remote.max_idle_timeout_ms);

    const max_udp = @min(local.max_udp_payload_size, remote.max_udp_payload_size);
    assert(max_udp >= min_udp_payload_size);
    return NegotiatedParameters{
        .effective_idle_timeout_ms = idle,
        .max_udp_payload_size = max_udp,
        .send_max_data = remote.initial_max_data,
        // Our locally-initiated bidi streams are limited by peer's bidi_remote parameter (§18.2).
        .send_max_stream_data_bidi_local = remote.initial_max_stream_data_bidi_remote,
        .send_max_stream_data_bidi_remote = remote.initial_max_stream_data_bidi_local,
        .send_max_stream_data_uni = remote.initial_max_stream_data_uni,
        .send_max_streams_bidi = remote.initial_max_streams_bidi,
        .send_max_streams_uni = remote.initial_max_streams_uni,
        .peer_ack_delay_exponent = remote.ack_delay_exponent,
        .peer_max_ack_delay_ms = remote.max_ack_delay_ms,
        .disable_active_migration = local.disable_active_migration or
            remote.disable_active_migration,
        .peer_active_cid_limit = remote.active_connection_id_limit,
        .peer_max_datagram_frame_size = remote.max_datagram_frame_size,
        .peer_grease_quic_bit = remote.grease_quic_bit,
    };
}

/// Deterministically encodes `params` in canonical ascending parameter-ID order into `buffer`.
pub fn encode(
    buffer: []u8,
    role: Role,
    params: *const TransportParameters,
) Error![]const u8 {
    try validate_structure(params, role);
    if (params.initial_source_cid == null) return error.MissingInitialSourceCid;
    if (role == .server and params.original_destination_cid == null) {
        return error.MissingOriginalDestinationCid;
    }

    var off: usize = 0;
    if (params.original_destination_cid) |cid| {
        try write_bytes_param(buffer, &off, id_original_destination_cid, cid.slice());
    }
    if (params.max_idle_timeout_ms != 0) {
        try write_varint_param(buffer, &off, id_max_idle_timeout, params.max_idle_timeout_ms);
    }
    if (params.stateless_reset_token) |tok| {
        try write_bytes_param(buffer, &off, id_stateless_reset_token, &tok);
    }
    if (params.max_udp_payload_size != default_max_udp_payload_size) {
        try write_varint_param(buffer, &off, id_max_udp_payload_size, params.max_udp_payload_size);
    }
    try encode_flow_and_ack(buffer, &off, params);
    if (params.disable_active_migration) {
        try write_empty_param(buffer, &off, id_disable_active_migration);
    }
    if (params.preferred_address) |*pa| try write_preferred_address(buffer, &off, pa);
    if (params.active_connection_id_limit != default_active_cid_limit) {
        try write_varint_param(
            buffer,
            &off,
            id_active_connection_id_limit,
            params.active_connection_id_limit,
        );
    }
    try write_bytes_param(buffer, &off, id_initial_source_cid, params.initial_source_cid.?.slice());
    if (params.retry_source_cid) |cid| {
        try write_bytes_param(buffer, &off, id_retry_source_cid, cid.slice());
    }
    if (params.max_datagram_frame_size) |dg| {
        try write_varint_param(buffer, &off, id_max_datagram_frame_size, dg);
    }
    if (params.grease_quic_bit) try write_empty_param(buffer, &off, id_grease_quic_bit);

    assert(off >= 2);
    assert(off <= buffer.len);
    return buffer[0..off];
}

/// Decodes a QUIC v1 transport parameters byte slice for `peer_role`, rejecting duplicates
/// and out-of-range values while ignoring unknown extension parameters per RFC 9000 Section 7.4.2.
pub fn decode(bytes: []const u8, peer_role: Role) Error!TransportParameters {
    var params = TransportParameters{};
    var seen_known: u32 = 0;
    var unknown_ids: [max_unknown_parameters]u64 = undefined;
    var unknown_count: u32 = 0;

    var off: usize = 0;
    while (off < bytes.len) {
        const id_res = try map_vi(varint.decode(bytes[off..]));
        off += id_res.consumed;
        const len_res = try map_vi(varint.decode(bytes[off..]));
        off += len_res.consumed;
        if (len_res.value > bytes.len - off) return error.Truncated;
        const val_len: usize = @intCast(len_res.value);
        const val = bytes[off .. off + val_len];
        off += val_len;

        if (known_bit_index(id_res.value)) |bit_idx| {
            const bit: u32 = @as(u32, 1) << bit_idx;
            if ((seen_known & bit) != 0) return error.DuplicateParameter;
            seen_known |= bit;
            try apply_known_param(&params, id_res.value, val);
        } else {
            for (unknown_ids[0..unknown_count]) |prev| {
                if (prev == id_res.value) return error.DuplicateParameter;
            }
            if (unknown_count >= max_unknown_parameters) return error.TooManyUnknownParameters;
            unknown_ids[unknown_count] = id_res.value;
            unknown_count += 1;
        }
    }

    params.unknown_parameter_count = unknown_count;
    try validate_structure(&params, peer_role);
    assert(off == bytes.len);
    assert(params.unknown_parameter_count <= max_unknown_parameters);
    return params;
}

fn encode_flow_and_ack(
    buffer: []u8,
    off: *usize,
    params: *const TransportParameters,
) Error!void {
    if (params.initial_max_data != 0) {
        try write_varint_param(buffer, off, id_initial_max_data, params.initial_max_data);
    }
    if (params.initial_max_stream_data_bidi_local != 0) {
        try write_varint_param(
            buffer,
            off,
            id_initial_max_stream_data_bidi_local,
            params.initial_max_stream_data_bidi_local,
        );
    }
    if (params.initial_max_stream_data_bidi_remote != 0) {
        try write_varint_param(
            buffer,
            off,
            id_initial_max_stream_data_bidi_remote,
            params.initial_max_stream_data_bidi_remote,
        );
    }
    if (params.initial_max_stream_data_uni != 0) {
        try write_varint_param(
            buffer,
            off,
            id_initial_max_stream_data_uni,
            params.initial_max_stream_data_uni,
        );
    }
    if (params.initial_max_streams_bidi != 0) {
        try write_varint_param(
            buffer,
            off,
            id_initial_max_streams_bidi,
            params.initial_max_streams_bidi,
        );
    }
    if (params.initial_max_streams_uni != 0) {
        try write_varint_param(
            buffer,
            off,
            id_initial_max_streams_uni,
            params.initial_max_streams_uni,
        );
    }
    if (params.ack_delay_exponent != default_ack_delay_exponent) {
        try write_varint_param(buffer, off, id_ack_delay_exponent, params.ack_delay_exponent);
    }
    if (params.max_ack_delay_ms != default_max_ack_delay_ms) {
        try write_varint_param(buffer, off, id_max_ack_delay, params.max_ack_delay_ms);
    }
    assert(off.* <= buffer.len);
    assert(params.ack_delay_exponent <= max_ack_delay_exponent);
}

fn known_bit_index(param_id: u64) ?u5 {
    const idx: ?u5 = switch (param_id) {
        id_original_destination_cid => 0,
        id_max_idle_timeout => 1,
        id_stateless_reset_token => 2,
        id_max_udp_payload_size => 3,
        id_initial_max_data => 4,
        id_initial_max_stream_data_bidi_local => 5,
        id_initial_max_stream_data_bidi_remote => 6,
        id_initial_max_stream_data_uni => 7,
        id_initial_max_streams_bidi => 8,
        id_initial_max_streams_uni => 9,
        id_ack_delay_exponent => 10,
        id_max_ack_delay => 11,
        id_disable_active_migration => 12,
        id_preferred_address => 13,
        id_active_connection_id_limit => 14,
        id_initial_source_cid => 15,
        id_retry_source_cid => 16,
        id_max_datagram_frame_size => 17,
        id_grease_quic_bit => 18,
        else => null,
    };
    if (idx) |b| assert(b <= 18);
    return idx;
}

fn apply_known_param(params: *TransportParameters, param_id: u64, val: []const u8) Error!void {
    assert(known_bit_index(param_id) != null);
    switch (param_id) {
        id_original_destination_cid => {
            params.original_destination_cid = try ConnectionId.from_slice(val);
        },
        id_max_idle_timeout => params.max_idle_timeout_ms = try read_exact_varint(val),
        id_stateless_reset_token => {
            if (val.len != stateless_reset_token_bytes) return error.InvalidParameterLength;
            params.stateless_reset_token = val[0..stateless_reset_token_bytes].*;
        },
        id_max_udp_payload_size => params.max_udp_payload_size = try read_exact_varint(val),
        id_initial_max_data => params.initial_max_data = try read_exact_varint(val),
        id_initial_max_stream_data_bidi_local => {
            params.initial_max_stream_data_bidi_local = try read_exact_varint(val);
        },
        id_initial_max_stream_data_bidi_remote => {
            params.initial_max_stream_data_bidi_remote = try read_exact_varint(val);
        },
        id_initial_max_stream_data_uni => {
            params.initial_max_stream_data_uni = try read_exact_varint(val);
        },
        id_initial_max_streams_bidi => params.initial_max_streams_bidi = try read_exact_varint(val),
        id_initial_max_streams_uni => params.initial_max_streams_uni = try read_exact_varint(val),
        id_ack_delay_exponent => params.ack_delay_exponent = try read_exact_varint(val),
        id_max_ack_delay => params.max_ack_delay_ms = try read_exact_varint(val),
        id_disable_active_migration => {
            if (val.len != 0) return error.InvalidParameterLength;
            params.disable_active_migration = true;
        },
        id_preferred_address => params.preferred_address = try decode_preferred_address(val),
        id_active_connection_id_limit => {
            params.active_connection_id_limit = try read_exact_varint(val);
        },
        id_initial_source_cid => params.initial_source_cid = try ConnectionId.from_slice(val),
        id_retry_source_cid => params.retry_source_cid = try ConnectionId.from_slice(val),
        id_max_datagram_frame_size => params.max_datagram_frame_size = try read_exact_varint(val),
        id_grease_quic_bit => {
            if (val.len != 0) return error.InvalidParameterLength;
            params.grease_quic_bit = true;
        },
        else => unreachable,
    }
    assert(params.unknown_parameter_count <= max_unknown_parameters);
}

fn read_exact_varint(val: []const u8) Error!u64 {
    if (val.len == 0) return error.InvalidParameterLength;
    const res = try map_vi(varint.decode(val));
    if (res.consumed != val.len) return error.InvalidParameterLength;
    assert(res.value <= varint.varint_max);
    assert(res.consumed == val.len);
    return res.value;
}

fn decode_preferred_address(val: []const u8) Error!PreferredAddress {
    if (val.len < 4 + 2 + 16 + 2 + 1 + stateless_reset_token_bytes) {
        return error.InvalidParameterLength;
    }
    const cid_len = val[24];
    if (cid_len == 0 or cid_len > max_cid_bytes) return error.InvalidCidLength;
    const expected_len: usize = 25 + @as(usize, cid_len) + stateless_reset_token_bytes;
    if (val.len != expected_len) return error.InvalidParameterLength;

    const cid = try ConnectionId.from_slice(val[25 .. 25 + cid_len]);
    const tok_start = 25 + cid_len;
    assert(tok_start + stateless_reset_token_bytes == val.len);
    assert(cid.len == cid_len);
    return PreferredAddress{
        .ipv4_address = val[0..4].*,
        .ipv4_port = std.mem.readInt(u16, val[4..6], .big),
        .ipv6_address = val[6..22].*,
        .ipv6_port = std.mem.readInt(u16, val[22..24], .big),
        .connection_id = cid,
        .stateless_reset_token = val[tok_start..][0..stateless_reset_token_bytes].*,
    };
}

fn write_preferred_address(buffer: []u8, off: *usize, pa: *const PreferredAddress) Error!void {
    assert(pa.connection_id.len >= 1 and pa.connection_id.len <= max_cid_bytes);
    const val_len: usize = 25 + @as(usize, pa.connection_id.len) + stateless_reset_token_bytes;
    try write_vi(buffer, off, id_preferred_address);
    try write_vi(buffer, off, val_len);
    if (buffer.len - off.* < val_len) return error.BufferTooSmall;

    const dst = buffer[off.* .. off.* + val_len];
    @memcpy(dst[0..4], &pa.ipv4_address);
    std.mem.writeInt(u16, dst[4..6], pa.ipv4_port, .big);
    @memcpy(dst[6..22], &pa.ipv6_address);
    std.mem.writeInt(u16, dst[22..24], pa.ipv6_port, .big);
    dst[24] = pa.connection_id.len;
    @memcpy(dst[25 .. 25 + pa.connection_id.len], pa.connection_id.slice());
    @memcpy(dst[25 + pa.connection_id.len ..], &pa.stateless_reset_token);
    off.* += val_len;
    assert(off.* <= buffer.len);
}

fn write_varint_param(buffer: []u8, off: *usize, param_id: u64, value: u64) Error!void {
    const val_len = try map_vi(varint.encoded_len(value));
    try write_vi(buffer, off, param_id);
    try write_vi(buffer, off, val_len);
    try write_vi(buffer, off, value);
    assert(val_len >= 1 and val_len <= 8);
    assert(off.* <= buffer.len);
}

fn write_bytes_param(buffer: []u8, off: *usize, param_id: u64, data: []const u8) Error!void {
    try write_vi(buffer, off, param_id);
    try write_vi(buffer, off, data.len);
    if (buffer.len - off.* < data.len) return error.BufferTooSmall;
    if (data.len > 0) @memcpy(buffer[off.* .. off.* + data.len], data);
    off.* += data.len;
    assert(off.* <= buffer.len);
    assert(data.len <= off.*);
}

fn write_empty_param(buffer: []u8, off: *usize, param_id: u64) Error!void {
    try write_vi(buffer, off, param_id);
    try write_vi(buffer, off, 0);
    assert(off.* <= buffer.len);
    assert(off.* >= 2);
}

fn write_vi(buffer: []u8, off: *usize, value: u64) Error!void {
    const n = try map_vi(varint.encode(buffer[off.*..], value));
    off.* += n;
    assert(n >= 1);
    assert(off.* <= buffer.len);
}

fn map_vi(res: anytype) Error!@typeInfo(@TypeOf(res)).error_union.payload {
    return res catch |err| switch (err) {
        error.BufferTooSmall => error.BufferTooSmall,
        error.Truncated => error.Truncated,
        error.VarIntOverflow => error.VarIntOverflow,
        else => unreachable,
    };
}

const testing = std.testing;

test "RFC 9001 Appendix A.2 exact 50-byte ClientHello transport parameters vector" {
    // Exact 50-byte TLS extension 0x0039 body from RFC 9001 Appendix A.2 (includes non-minimal
    // 4-byte varints 80 00 ff ff and unsorted parameter IDs).
    const rfc_client_params = [_]u8{
        0x04, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x05, 0x04, 0x80, 0x00, 0xff, 0xff, 0x07, 0x04, 0x80, 0x00,
        0xff, 0xff, 0x08, 0x01, 0x10, 0x01, 0x04, 0x80, 0x00, 0x75,
        0x30, 0x09, 0x01, 0x10, 0x0f, 0x08, 0x83, 0x94, 0xc8, 0xf0,
        0x3e, 0x51, 0x57, 0x08, 0x06, 0x04, 0x80, 0x00, 0xff, 0xff,
    };
    const dec = try decode(&rfc_client_params, .client);
    try testing.expectEqual(varint.varint_max, dec.initial_max_data);
    try testing.expectEqual(@as(u64, 65_535), dec.initial_max_stream_data_bidi_local);
    try testing.expectEqual(@as(u64, 65_535), dec.initial_max_stream_data_bidi_remote);
    try testing.expectEqual(@as(u64, 65_535), dec.initial_max_stream_data_uni);
    try testing.expectEqual(@as(u64, 16), dec.initial_max_streams_bidi);
    try testing.expectEqual(@as(u64, 16), dec.initial_max_streams_uni);
    try testing.expectEqual(@as(u64, 30_000), dec.max_idle_timeout_ms);
    const exp_scid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    try testing.expect(dec.initial_source_cid.?.eql_slice(&exp_scid));

    try validate_peer_parameters(.client, &dec, &CidExpectation{
        .initial_source_cid = &exp_scid,
    });

    // Re-encoding is deterministic and decodes back to an identical TransportParameters value.
    var buf1: [256]u8 = undefined;
    var buf2: [256]u8 = undefined;
    const enc1 = try encode(&buf1, .client, &dec);
    const enc2 = try encode(&buf2, .client, &dec);
    try testing.expectEqualSlices(u8, enc1, enc2);
    try testing.expectEqualDeep(dec, try decode(enc1, .client));
}

test "Zakura quinn/Iroh client-server round-trip, Retry CID auth, and negotiation" {
    const client_scid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const server_scid = [_]u8{ 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18 };
    const orig_dcid = [_]u8{ 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 };
    const retry_scid = [_]u8{ 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38 };

    const client_p = try zakura_default(.client, &client_scid, null, 1_024);
    var server_p = try zakura_default(.server, &server_scid, &orig_dcid, 512);
    server_p.max_idle_timeout_ms = 60_000;
    server_p.max_udp_payload_size = 1_472;
    server_p.stateless_reset_token = [_]u8{0xaa} ** 16;
    server_p.retry_source_cid = try ConnectionId.from_slice(&retry_scid);
    server_p.preferred_address = .{
        .ipv4_address = .{ 127, 0, 0, 1 },
        .ipv4_port = 8233,
        .ipv6_address = [_]u8{0} ** 15 ++ [_]u8{1},
        .ipv6_port = 8233,
        .connection_id = try ConnectionId.from_slice(&.{ 0xde, 0xad, 0xbe, 0xef }),
        .stateless_reset_token = [_]u8{0xbb} ** 16,
    };

    var c_buf: [256]u8 = undefined;
    var s_buf: [256]u8 = undefined;
    const c_wire = try encode(&c_buf, .client, &client_p);
    const s_wire = try encode(&s_buf, .server, &server_p);

    const c_dec = try decode(c_wire, .client);
    const s_dec = try decode(s_wire, .server);
    try testing.expectEqualDeep(client_p, c_dec);
    try testing.expectEqualDeep(server_p, s_dec);

    try validate_peer_parameters(.server, &s_dec, &CidExpectation{
        .initial_source_cid = &server_scid,
        .original_destination_cid = &orig_dcid,
        .retry_source_cid = &retry_scid,
    });

    const neg = try negotiate(&client_p, .client, &s_dec, .server);
    try testing.expectEqual(@as(u64, 60_000), neg.effective_idle_timeout_ms);
    try testing.expectEqual(@as(u64, 1_472), neg.max_udp_payload_size);
    try testing.expectEqual(zakura_receive_window_bytes, neg.send_max_data);
    try testing.expectEqual(@as(u64, 512), neg.send_max_streams_bidi);
    try testing.expectEqual(@as(u64, 0), neg.send_max_streams_uni);
    try testing.expect(!neg.peer_grease_quic_bit);
    try testing.expectEqual(@as(?u64, null), neg.peer_max_datagram_frame_size);
}

test "unknown extension parameters ignored; duplicates, role violations, and bad ranges rejected" {
    // Unknown parameter ID 0x3b (GREASE/extension) with 2-byte payload is ignored cleanly.
    const with_unknown = [_]u8{
        0x0f, 0x02, 0xaa, 0xbb,
        0x3b, 0x02, 0x12, 0x34,
        0x20, 0x02, 0x44, 0xb0,
        0x6a, 0xb2, 0x00,
    };
    const dec = try decode(&with_unknown, .client);
    try testing.expectEqual(@as(u32, 1), dec.unknown_parameter_count);
    try testing.expectEqual(@as(?u64, 1_200), dec.max_datagram_frame_size);
    try testing.expect(dec.grease_quic_bit);

    // Duplicate known and duplicate unknown IDs fail closed.
    const dup_known = [_]u8{ 0x01, 0x01, 0x05, 0x01, 0x01, 0x05 };
    const dup_unk = [_]u8{ 0x3b, 0x00, 0x3b, 0x00 };
    try testing.expectError(error.DuplicateParameter, decode(&dup_known, .client));
    try testing.expectError(error.DuplicateParameter, decode(&dup_unk, .client));

    // Server-only parameters from a client fail ServerOnlyParameter.
    try testing.expectError(error.ServerOnlyParameter, decode(&.{ 0x00, 0x01, 0xaa }, .client));
    try testing.expectError(error.ServerOnlyParameter, decode(&.{ 0x10, 0x01, 0xaa }, .client));

    // RFC 9000 range violations fail closed.
    const low_udp = [_]u8{ 0x03, 0x02, 0x44, 0xaf };
    const high_ack = [_]u8{ 0x0b, 0x04, 0x80, 0x00, 0x40, 0x00 };
    const trailing_vi = [_]u8{ 0x01, 0x02, 0x05, 0x00 };
    try testing.expectError(error.InvalidMaxUdpPayloadSize, decode(&low_udp, .client));
    try testing.expectError(error.InvalidAckDelayExponent, decode(&.{ 0x0a, 0x01, 0x15 }, .client));
    try testing.expectError(error.InvalidMaxAckDelay, decode(&high_ack, .client));
    try testing.expectError(error.InvalidActiveCidLimit, decode(&.{ 0x0e, 0x01, 0x01 }, .client));
    try testing.expectError(error.InvalidParameterLength, decode(&.{ 0x0c, 0x01, 0x00 }, .client));
    try testing.expectError(error.InvalidParameterLength, decode(&trailing_vi, .client));

    // Unexpected retry_source_cid when no Retry occurred fails closed.
    const srv_retry_bytes = [_]u8{ 0x00, 0x01, 0x01, 0x0f, 0x01, 0x02, 0x10, 0x01, 0x03 };
    const srv_with_retry = try decode(&srv_retry_bytes, .server);
    try testing.expectError(
        error.UnexpectedRetrySourceCid,
        validate_peer_parameters(.server, &srv_with_retry, &CidExpectation{
            .initial_source_cid = &.{0x02},
            .original_destination_cid = &.{0x01},
        }),
    );

    // Missing or mismatched CID authentication fails closed.
    try testing.expectError(
        error.InitialSourceCidMismatch,
        validate_peer_parameters(.client, &dec, &CidExpectation{ .initial_source_cid = &.{0xaa} }),
    );
    const no_iscid = try decode(&.{ 0x01, 0x01, 0x10 }, .client);
    try testing.expectError(
        error.MissingInitialSourceCid,
        validate_peer_parameters(.client, &no_iscid, &CidExpectation{ .initial_source_cid = "" }),
    );
}

test "Zakura negotiated flow-control windows validated against real NU7 Mainnet blocks" {
    // Runtime fixture read in tests only; core production code performs zero I/O and zero alloc.
    const reference = @import("../testing/root.zig").reference;
    const file = std.fs.cwd().openFile("fixtures/nu7.zref", .{}) catch return;
    defer file.close();
    const raw_ref = try file.readToEndAlloc(testing.allocator, reference.file_size + 1);
    defer testing.allocator.free(raw_ref);

    var ref_reader = try reference.Reader.init(raw_ref);
    const client_p = try zakura_default(.client, &.{ 1, 2, 3, 4 }, null, 1_024);
    const server_p = try zakura_default(.server, &.{ 5, 6, 7, 8 }, &.{ 9, 10, 11, 12 }, 1_024);
    const neg = try negotiate(&client_p, .client, &server_p, .server);

    var total_block_bytes: u64 = 0;
    for (0..8) |_| {
        const rec = try ref_reader.next();
        total_block_bytes += rec.bytes.len;
        try testing.expect(rec.bytes.len <= neg.send_max_stream_data_bidi_local);
        try testing.expect(rec.bytes.len <= neg.send_max_data);
    }
    try testing.expect(total_block_bytes > 0);
    try testing.expect(total_block_bytes <= neg.send_max_data);
}

test "seeded fuzz test for transport parameter decoder never panics" {
    var prng = std.Random.DefaultPrng.init(0x5150_4152_414d_0001);
    const rand = prng.random();
    var fuzz_buf: [256]u8 = undefined;

    for (0..500) |_| {
        const len = rand.intRangeAtMost(usize, 0, fuzz_buf.len);
        rand.bytes(fuzz_buf[0..len]);
        _ = decode(fuzz_buf[0..len], .client) catch {};
        _ = decode(fuzz_buf[0..len], .server) catch {};
    }
}
