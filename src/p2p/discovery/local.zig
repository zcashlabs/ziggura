//! Bounded local Zakura `p2p-v2/5` discovery self-record renewal and durable monotonic sequence.
//!
//! Pure record/context/cadence logic is separated from one minimal Linux file-I/O boundary
//! patterned on `src/daemon/identity_store.zig` (strict `O_NOFOLLOW`, regular file, `uid`, `nlink
//! == 1`,
//! `0o600` permissions, exact size, network+node binding, BLAKE2b-256 checksum, atomic
//! temp-write + `fsync` + `renameat` + dir `fsync`). Zero sockets, zero public dialing, zero OS
//! RNG inside pure logic, zero heap allocation, and zero key-material storage or exposure.
//!
//! Provenance and license attribution:
//! - Record TTL (`24h`), refresh lead (`10m`), monotonic sequence floor (`max(stored + 1, now)`),
//!   and store-before-publish ordering derived from stock Zakura (`zakura-network` discovery
//!   `protocol.rs`, `state.rs`, `sequence_file.rs`; MIT OR Apache-2.0).
//! - Hardened file-I/O invariants patterned on local `src/daemon/identity_store.zig`; network/chain
//!   context matches `src/wire/v2/handshake.zig` / `src/p2p/v2/exchange/control.zig` /
//!   `src/p2p/v2/link/root.zig`.

const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const c = @import("../../common/root.zig").codec;
const discovery_book = @import("book.zig");
const record = @import("../../wire/root.zig").discovery.record;
const rules = @import("../../chain/root.zig").rules;
const tls = @import("../../quic/root.zig").tls;
const v2_control = @import("../v2/exchange/control.zig");
const v2_handshake = @import("../../wire/root.zig").v2.handshake;
const v2_relay_wire = @import("../../wire/root.zig").tx_relay;

/// Default discovery book capacity owned by the daemon.
pub const book_capacity: u16 = 64;
/// Production discovery book type owned by the caller.
pub const Book = discovery_book.Book(book_capacity);

/// Stock Zakura default self-record lifetime (`24h`) and renewal lead window (`10m`).
pub const default_record_ttl_secs: u64 = 24 * 60 * 60;
pub const default_refresh_lead_secs: u64 = 10 * 60;

/// Lexicographically sorted native services advertised on loopback (Spec 03 §6.3).
pub const advertised_services = [_][]const u8{
    v2_relay_wire.service_id,
    record.service_block_sync,
    record.service_discovery,
    record.service_header_sync,
    record.service_service_discovery,
};

const seq_magic = "ZKdseq01";
const seq_seal_domain = "ZakuraDiscSeqV01";
const seq_header_bytes: usize = 8 + 4 + 32;
const seq_payload_bytes: usize = seq_header_bytes + 8;
pub const seq_file_bytes: usize = seq_payload_bytes + 32;
pub const seq_filename_len: usize = 18 + 64 + 4;
const SeqRecord = [seq_file_bytes]u8;

comptime {
    assert(book_capacity == 64);
    assert(default_record_ttl_secs == record.default_max_record_ttl);
    assert(default_refresh_lead_secs < default_record_ttl_secs);
    assert(advertised_services.len == 5);
    for (1..advertised_services.len) |i| {
        assert(std.mem.order(u8, advertised_services[i - 1], advertised_services[i]) == .lt);
    }
    assert(seq_magic.len == 8);
    assert(seq_seal_domain.len == 16);
    assert(seq_file_bytes == 84);
    assert(seq_filename_len == 86);
}

/// Explicit fail-closed error set for local discovery record lifecycle and sequence storage.
pub const Error = error{
    BookMismatch,
    ClockOverflow,
    IdentityMismatch,
    InvalidConfig,
    InvalidPort,
    InvalidRecord,
    InvalidSequenceFile,
    NotInitialized,
    SequenceBinding,
    SequenceChecksum,
    SequenceIo,
    SequenceLength,
    SequenceOverflow,
    SequenceOwnership,
    SequencePermissions,
    SequenceStateMismatch,
    SequenceSymlink,
};

/// Startup configuration for local loopback-only self-record publication.
pub const Config = struct {
    dir: std.fs.Dir,
    network: rules.Network,
    port: u16,
    record_ttl_secs: u64 = default_record_ttl_secs,
    refresh_lead_secs: u64 = default_refresh_lead_secs,
};

/// Compact local discovery publisher state (no secret key material, no heap allocation).
pub const Local = struct {
    dir: std.fs.Dir = undefined,
    node_id: [32]u8 = @splat(0),
    network: rules.Network = .mainnet,
    port: u16 = 0,
    record_ttl_secs: u64 = default_record_ttl_secs,
    refresh_lead_secs: u64 = default_refresh_lead_secs,
    last_sequence: u64 = 0,
    expires: u64 = 0,
    initialized: bool = false,

    /// Initializes `book` in `.loopback_only` mode, durably advances this node's monotonic
    /// sequence in `cfg.dir`, signs `127.0.0.1:cfg.port`, and verifies+stores it via
    /// `book.ingest_local`. Fails closed without mutating disk or `self` on bad state.
    pub fn init(
        self: *Local,
        book: *Book,
        identity: *const tls.ZakuraIdentity,
        cfg: Config,
        now_seconds: u64,
        random: std.Random,
    ) Error!void {
        self.initialized = false;
        try validate_config(cfg);
        const previous = try load_sequence(cfg.dir, cfg.network, identity.node_id);
        const seq = try next_sequence(previous, now_seconds);
        const expires = try compute_expiry(now_seconds, cfg.record_ttl_secs);
        const ctx = context_for(cfg.network, now_seconds);

        var wire_buf: [record.max_record_bytes]u8 = undefined;
        const wire = try sign_and_verify_loopback(
            &wire_buf,
            identity,
            ctx,
            cfg.port,
            seq,
            expires,
            random,
        );
        try store_sequence(cfg.dir, cfg.network, identity.node_id, seq, random);

        var disc_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &disc_key);
        random.bytes(&disc_key);
        book.init(.{
            .local_node_id = identity.node_id,
            .disclosure_key = disc_key,
            .scope = .loopback_only,
            .max_record_ttl_secs = cfg.record_ttl_secs,
        });
        const outcome = book.ingest_local(wire, ctx) catch return error.InvalidRecord;
        assert(outcome == .added);

        self.* = .{
            .dir = cfg.dir,
            .node_id = identity.node_id,
            .network = cfg.network,
            .port = cfg.port,
            .record_ttl_secs = cfg.record_ttl_secs,
            .refresh_lead_secs = cfg.refresh_lead_secs,
            .last_sequence = seq,
            .expires = expires,
            .initialized = true,
        };
        assert(self.is_fresh(now_seconds));
    }

    /// Renews the local loopback record when within `refresh_lead_secs` of expiry (or expired).
    /// Returns `false` (strict no-op) while still fresh, or `true` after durable update.
    pub fn renew(
        self: *Local,
        book: *Book,
        identity: *const tls.ZakuraIdentity,
        now_seconds: u64,
        random: std.Random,
    ) Error!bool {
        if (!self.initialized) return error.NotInitialized;
        if (!std.mem.eql(u8, &identity.node_id, &self.node_id)) return error.IdentityMismatch;
        if (!std.mem.eql(u8, &book.config.local_node_id, &self.node_id) or
            book.config.scope != .loopback_only)
        {
            return error.BookMismatch;
        }
        if (self.is_fresh(now_seconds)) return false;

        const on_disk = try load_sequence(self.dir, self.network, self.node_id);
        if (on_disk == null or on_disk.? != self.last_sequence) {
            return error.SequenceStateMismatch;
        }
        const seq = try next_sequence(self.last_sequence, now_seconds);
        const expires = try compute_expiry(now_seconds, self.record_ttl_secs);
        const ctx = context_for(self.network, now_seconds);

        var wire_buf: [record.max_record_bytes]u8 = undefined;
        const wire = try sign_and_verify_loopback(
            &wire_buf,
            identity,
            ctx,
            self.port,
            seq,
            expires,
            random,
        );
        try store_sequence(self.dir, self.network, self.node_id, seq, random);

        const outcome = book.ingest_local(wire, ctx) catch return error.InvalidRecord;
        assert(outcome == .updated);
        self.last_sequence = seq;
        self.expires = expires;
        assert(self.is_fresh(now_seconds));
        return true;
    }

    /// Returns true while the currently published record stays outside the renewal lead window.
    pub fn is_fresh(self: *const Local, now_seconds: u64) bool {
        assert(self.initialized);
        assert(self.refresh_lead_secs < self.record_ttl_secs);
        return is_record_fresh(self.expires, now_seconds, self.refresh_lead_secs);
    }

    /// Returns the Unix timestamp at which `renew` will next trigger.
    pub fn next_renew_at(self: *const Local) u64 {
        assert(self.initialized);
        assert(self.expires >= self.refresh_lead_secs);
        return self.expires - self.refresh_lead_secs;
    }

    /// Returns the `v2_link`-matched verification context for this node at `now_seconds`.
    pub fn context(self: *const Local, now_seconds: u64) record.Context {
        assert(self.initialized);
        const ctx = context_for(self.network, now_seconds);
        assert(ctx.network_id == network_id_for(self.network));
        return ctx;
    }
};

/// Returns the strictly loopback `127.0.0.1:port` address, rejecting `port == 0`.
pub fn loopback_addr(port: u16) Error!std.net.Address {
    if (port == 0) return error.InvalidPort;
    const addr = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    assert(addr.getPort() == port);
    assert(discovery_book.AddressScope.loopback_only.allows(addr));
    return addr;
}

/// Maps `rules.Network` to the wire `network_id: u8` used by `v2_link` and `discovery_record`.
pub fn network_id_for(network: rules.Network) u8 {
    const net_id = v2_control.network_id_for(network);
    const narrowed: u8 = @intCast(@intFromEnum(net_id));
    assert(narrowed >= record.network_mainnet);
    assert(narrowed <= record.network_regtest);
    return narrowed;
}

/// Builds the exact `discovery_record.Context` matching `v2_link` for `network` at `now_seconds`.
pub fn context_for(network: rules.Network, now_seconds: u64) record.Context {
    const hs = v2_handshake.HandshakeConfig.for_network(v2_control.network_id_for(network));
    const ctx = record.Context{
        .network_id = @intCast(@intFromEnum(hs.network_id)),
        .chain_id = hs.chain_id,
        .now = now_seconds,
        .protocol_min = hs.protocol_min,
        .protocol_max = hs.protocol_max,
    };
    assert(ctx.network_id == network_id_for(network));
    assert(ctx.protocol_min <= ctx.protocol_max);
    return ctx;
}

/// Computes the strictly monotonic next sequence (`>= 1`), failing closed on `u64` overflow.
pub fn next_sequence(previous: ?u64, now_seconds: u64) Error!u64 {
    const seq = if (previous) |prev| blk: {
        if (prev == 0) return error.SequenceBinding;
        const min_next = std.math.add(u64, prev, 1) catch return error.SequenceOverflow;
        break :blk @max(min_next, now_seconds);
    } else @max(@as(u64, 1), now_seconds);
    assert(seq >= 1);
    assert(previous == null or seq > previous.?);
    return seq;
}

/// Computes record expiry timestamp (`now_seconds + ttl_secs`), failing closed on overflow.
pub fn compute_expiry(now_seconds: u64, ttl_secs: u64) Error!u64 {
    if (ttl_secs == 0 or ttl_secs > record.default_max_record_ttl) return error.InvalidConfig;
    const expires = std.math.add(u64, now_seconds, ttl_secs) catch return error.ClockOverflow;
    assert(expires > now_seconds);
    assert(expires - now_seconds == ttl_secs);
    return expires;
}

/// Pure stock Zakura freshness check (`expires > now +| lead_secs`).
pub fn is_record_fresh(expires: u64, now_seconds: u64, lead_secs: u64) bool {
    const threshold = now_seconds +| lead_secs;
    assert(threshold >= now_seconds);
    assert(threshold >= lead_secs);
    return expires > threshold;
}

/// Formats the node-specific sequence filename `.ziggura-disc-seq-<64-hex-node-id>.dat`.
pub fn sequence_filename(node_id: [32]u8, dst: *[96]u8) [:0]const u8 {
    const path = std.fmt.bufPrintZ(dst, ".ziggura-disc-seq-{x}.dat", .{&node_id}) catch unreachable;
    assert(path.len == seq_filename_len);
    assert(!std.mem.endsWith(u8, path, ".key"));
    return path;
}

/// Pure canonical binary encoding of the 84-byte sealed sequence file record.
pub fn encode_sequence_file(network: rules.Network, node_id: [32]u8, sequence: u64) SeqRecord {
    assert(sequence >= 1);
    var raw: SeqRecord = undefined;
    write_seq_header(network, node_id, raw[0..seq_header_bytes]);
    std.mem.writeInt(u64, raw[seq_header_bytes..seq_payload_bytes], sequence, .little);
    raw[seq_payload_bytes..seq_file_bytes].* = seal_seq(&raw);
    assert(std.mem.eql(u8, raw[0..8], seq_magic));
    return raw;
}

/// Pure decoding and integrity/binding validation of an 84-byte sequence file record.
pub fn decode_sequence_file(
    raw: *const SeqRecord,
    network: rules.Network,
    node_id: [32]u8,
) Error!u64 {
    var expected: [seq_header_bytes]u8 = undefined;
    write_seq_header(network, node_id, &expected);
    if (!std.mem.eql(u8, &expected, raw[0..seq_header_bytes])) return error.SequenceBinding;
    const expected_seal = seal_seq(raw);
    const stored_seal = raw[seq_payload_bytes..seq_file_bytes].*;
    if (!std.crypto.timing_safe.eql([32]u8, stored_seal, expected_seal)) {
        return error.SequenceChecksum;
    }
    const seq = std.mem.readInt(u64, raw[seq_header_bytes..seq_payload_bytes], .little);
    if (seq == 0) return error.SequenceBinding;
    assert(seq >= 1);
    assert(raw.len == seq_file_bytes);
    return seq;
}

fn validate_config(cfg: Config) Error!void {
    _ = try loopback_addr(cfg.port);
    if (cfg.record_ttl_secs == 0 or cfg.record_ttl_secs > record.default_max_record_ttl) {
        return error.InvalidConfig;
    }
    if (cfg.refresh_lead_secs >= cfg.record_ttl_secs) return error.InvalidConfig;
    assert(cfg.port != 0);
    assert(cfg.refresh_lead_secs < cfg.record_ttl_secs);
}

fn sign_and_verify_loopback(
    wire_buf: *[record.max_record_bytes]u8,
    identity: *const tls.ZakuraIdentity,
    ctx: record.Context,
    port: u16,
    sequence: u64,
    expires: u64,
    random: std.Random,
) Error![]const u8 {
    const addr = try loopback_addr(port);
    var sign_rand: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &sign_rand);
    random.bytes(&sign_rand);

    const wire = record.sign(
        wire_buf,
        identity,
        ctx,
        sequence,
        expires,
        &.{addr},
        &advertised_services,
        sign_rand,
    ) catch return error.InvalidRecord;
    var parsed: record.Record = undefined;
    record.parse_into(wire, &parsed) catch return error.InvalidRecord;
    record.verify_parsed(&parsed, ctx) catch return error.InvalidRecord;
    assert(std.mem.eql(u8, &parsed.node_id, &identity.node_id));
    assert(parsed.sequence == sequence);
    return wire;
}

fn write_seq_header(network: rules.Network, node_id: [32]u8, out: *[seq_header_bytes]u8) void {
    @memcpy(out[0..8], seq_magic);
    std.mem.writeInt(u32, out[8..12], network_id_for(network), .little);
    @memcpy(out[12..44], &node_id);
    assert(std.mem.eql(u8, out[0..8], seq_magic));
    assert(std.mem.eql(u8, out[12..44], &node_id));
}

fn seal_seq(raw: *const SeqRecord) [32]u8 {
    assert(raw.len == seq_file_bytes);
    assert(seq_seal_domain.len == 16);
    return c.digest(seq_seal_domain, .{raw[0..seq_payload_bytes]});
}

// ---------------------------------------------------------------------------
// Minimal file-I/O shell for the durable sequence file (patterned on identity_store.zig)
// ---------------------------------------------------------------------------

fn check_seq_file(file: std.fs.File) Error!void {
    const info = p.fstat(file.handle) catch return error.SequenceIo;
    if (!p.S.ISREG(info.mode)) return error.InvalidSequenceFile;
    if (info.uid != p.geteuid() or info.nlink != 1) return error.SequenceOwnership;
    if (info.mode & 0o7777 != 0o600) return error.SequencePermissions;
    if (info.size != seq_file_bytes) return error.SequenceLength;
    assert(info.nlink == 1);
    assert(info.mode & 0o077 == 0);
}

fn load_sequence(dir: std.fs.Dir, network: rules.Network, node_id: [32]u8) Error!?u64 {
    var path_buf: [96]u8 = undefined;
    const path = sequence_filename(node_id, &path_buf);
    const fd = p.openatZ(dir.fd, path, .{
        .ACCMODE = .RDONLY,
        .NONBLOCK = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0) catch |err| switch (err) {
        error.FileNotFound => return null,
        error.SymLinkLoop => return error.SequenceSymlink,
        else => return error.SequenceIo,
    };
    const file = std.fs.File{ .handle = fd };
    defer file.close();
    try check_seq_file(file);
    var raw: SeqRecord = undefined;
    const read_len = file.readAll(&raw) catch return error.SequenceIo;
    if (read_len != raw.len) return error.SequenceLength;
    const seq = try decode_sequence_file(&raw, network, node_id);
    assert(seq >= 1);
    assert(path.len == seq_filename_len);
    return seq;
}

fn store_sequence(
    dir: std.fs.Dir,
    network: rules.Network,
    node_id: [32]u8,
    sequence: u64,
    random: std.Random,
) Error!void {
    assert(sequence >= 1);
    var path_buf: [96]u8 = undefined;
    const path = sequence_filename(node_id, &path_buf);
    var nonce: [16]u8 = undefined;
    random.bytes(&nonce);
    var tmp_buf: [64]u8 = undefined;
    const temp = std.fmt.bufPrintZ(&tmp_buf, ".ziggura-disc-seq-{x}.tmp", .{&nonce}) catch
        unreachable;
    assert(!std.mem.eql(u8, temp, path));

    const raw = encode_sequence_file(network, node_id, sequence);
    const file = dir.createFileZ(temp, .{ .exclusive = true, .mode = 0o600 }) catch
        return error.SequenceIo;
    defer file.close();
    errdefer dir.deleteFileZ(temp) catch {};

    file.writeAll(&raw) catch return error.SequenceIo;
    try check_seq_file(file);
    file.sync() catch return error.SequenceIo;
    p.renameatZ(dir.fd, temp, dir.fd, path) catch return error.SequenceIo;
    p.fsync(dir.fd) catch return error.SequenceIo;
}

test {
    _ = @import("local_test.zig");
}
