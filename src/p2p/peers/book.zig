//! Deterministic, bounded address manager and outbound dial scheduler for native `p2p-v2/5`.
//!
//! Tracks peer `(NodeId, Endpoint)` pairs with explicit trust tiers (configured seeds, learned
//! untrusted endpoints, and proven peers), enforces dual deduplication over both `NodeId` and
//! `Endpoint`, protects seeds and proven peers from eviction, schedules fair round-robin
//! outbound dials under monotonic lease IDs with stale-disconnect fencing, fails closed on any
//! unexpected remote authenticated key, and encodes/restores canonical warm-start snapshots
//! with BLAKE2b-256 integrity checks. Zero sockets, zero file I/O, zero heap allocation.
//!
//! Provenance & licenses:
//! - Deterministic SplitMix64 backoff jitter reuses `src/common/seed.zig` (zakura-zig).
//! - Network selection matches `src/chain/rules.zig`; 32-byte authenticated `NodeId` matches
//!   `src/quic/tls/auth.zig` (`ID-9`, `zakura-quic` v3.0.0, MIT OR Apache-2.0).
//! - Address validation and canonical snapshot codec live in `src/p2p/peers/address.zig` and
//!   `src/p2p/peers/codec.zig` (IETF RFC 1122 / 4291 / 6890 / 7693, Simplified BSD License).

const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../../chain/root.zig").rules;
const seed_rng = @import("../../common/root.zig").seed;

pub const addr = @import("address.zig");
pub const codec = @import("codec.zig");

pub const NodeId = addr.NodeId;
pub const Scope = addr.Scope;
pub const IpAddr = addr.IpAddr;
pub const Endpoint = addr.Endpoint;
pub const Origin = codec.Origin;
pub const Trust = codec.Trust;

/// Default peer capacity sized for private loopback multi-peer daemons (~10 KiB in RAM).
pub const default_capacity: u16 = 64;

/// Maximum supported compile-time book capacity (bounds stack scratch and O(N) scans).
pub const max_capacity: u16 = 256;

/// Upper bound on consecutive failure streak counters and jitter percentage.
pub const max_fail_streak: u16 = 64;
pub const max_jitter_pct: u8 = 50;

comptime {
    assert(default_capacity >= 4 and default_capacity <= max_capacity);
    assert(max_fail_streak == 64);
    assert(max_jitter_pct == 50);
}

/// Active lease lifecycle state of one occupied peer slot.
pub const SlotState = enum(u8) {
    idle = 0,
    dialing = 1,
    connected = 2,
};

/// Cause of an outbound dial failure or disconnect, driving fail-closed backoff and quarantine.
pub const FailureReason = enum(u8) {
    clean = 0,
    timeout = 1,
    transport = 2,
    protocol = 3,
    key_mismatch = 4,
    lease_expired = 5,
};

/// Result of admitting a dynamically learned untrusted peer endpoint.
pub const LearnOutcome = enum(u8) {
    inserted = 0,
    already_known = 1,
};

/// Unified fail-closed error set for all `PeerBook` operations.
pub const Error = addr.AddrError || codec.CodecError || error{
    InvalidConfig,
    BookFull,
    IdentityConflict,
    EndpointConflict,
    PeerBusy,
    NotFound,
    StaleLease,
    InvalidLeaseState,
    LeaseExhausted,
    UnexpectedRemoteKey,
};

/// Explicit deterministic configuration for `Book(capacity).init`.
pub const Config = struct {
    network: rules.Network = .regtest,
    scope: Scope = .loopback_only,
    self_node_id: ?NodeId = null,
    seed: u64 = 0x7a6b_7062_0000_0001,
    max_active_leases: u16 = 4,
    allow_untrusted_dial: bool = false,
    allow_quarantined_seed_retry: bool = true,
    base_backoff_ms: u64 = 1_000,
    max_backoff_ms: u64 = 60_000,
    key_mismatch_backoff_ms: u64 = 300_000,
    clean_reconnect_ms: u64 = 1_000,
    dial_timeout_ms: u64 = 10_000,
    min_stable_session_ms: u64 = 5_000,
    jitter_pct: u8 = 25,
};

/// Exclusive outbound dial lease issued by `select_next_dial`, fenced by monotonic `lease_id`.
pub const DialLease = struct {
    lease_id: u64,
    node_id: NodeId,
    endpoint: Endpoint,
    origin: Origin,
    trust: Trust,
    issued_ms: u64,
    deadline_ms: u64,
};

/// Read-only snapshot of one tracked peer entry.
pub const PeerView = struct {
    node_id: NodeId,
    endpoint: Endpoint,
    origin: Origin,
    trust: Trust,
    state: SlotState,
    quarantined: bool,
    lease_id: u64,
    fail_streak: u16,
    success_count: u32,
    key_mismatch_count: u32,
    next_attempt_ms: u64,
    last_success_ms: u64,
    last_attempt_ms: u64,
};

/// Cumulative operational and security diagnostics exposed by `stats()`.
pub const Stats = struct {
    seeds_added: u64 = 0,
    learned_added: u64 = 0,
    evictions: u64 = 0,
    dials_issued: u64 = 0,
    dials_connected: u64 = 0,
    dials_proven: u64 = 0,
    dials_failed: u64 = 0,
    disconnects: u64 = 0,
    leases_expired: u64 = 0,
    stale_fenced: u64 = 0,
    key_mismatches: u64 = 0,
};

/// Default-capacity `PeerBook` for the private loopback multi-peer daemon.
pub const PeerBook = Book(default_capacity);

/// Pure, bounded, pointer-initialized peer address manager and outbound dial scheduler.
pub fn Book(comptime capacity: u16) type {
    comptime {
        assert(capacity >= 1 and capacity <= max_capacity);
    }

    const Entry = struct {
        occupied: bool = false,
        node_id: NodeId = addr.zero_node_id,
        endpoint: Endpoint = Endpoint.loopback_v4(1),
        origin: Origin = .learned,
        trust: Trust = .untrusted,
        state: SlotState = .idle,
        quarantined: bool = false,
        proven_in_lease: bool = false,
        lease_id: u64 = 0,
        lease_started_ms: u64 = 0,
        connected_since_ms: u64 = 0,
        fail_streak: u16 = 0,
        success_count: u32 = 0,
        key_mismatch_count: u32 = 0,
        last_success_ms: u64 = 0,
        last_attempt_ms: u64 = 0,
        next_attempt_ms: u64 = 0,
        added_ms: u64 = 0,

        fn view(self: *const @This()) PeerView {
            assert(self.occupied);
            assert((self.state == .idle) == (self.lease_id == 0));
            return .{
                .node_id = self.node_id,
                .endpoint = self.endpoint,
                .origin = self.origin,
                .trust = self.trust,
                .state = self.state,
                .quarantined = self.quarantined,
                .lease_id = self.lease_id,
                .fail_streak = self.fail_streak,
                .success_count = self.success_count,
                .key_mismatch_count = self.key_mismatch_count,
                .next_attempt_ms = self.next_attempt_ms,
                .last_success_ms = self.last_success_ms,
                .last_attempt_ms = self.last_attempt_ms,
            };
        }
    };

    return struct {
        const Self = @This();

        pub const max_peers: u16 = capacity;
        pub const snapshot_max_bytes: usize = codec.max_encoded_bytes(capacity);

        entries: [capacity]Entry,
        config: Config,
        rng: seed_rng.Random,
        count_val: u16,
        active_leases: u16,
        dial_cursor: u16,
        next_lease_id: u64,
        initialized: bool,
        stats_val: Stats,

        /// Validates `config` and initializes `self` in place without large stack copies.
        pub fn init(self: *Self, config: Config) Error!void {
            try validate_config(config);
            self.config = config;
            self.rng = .{ .state = config.seed };
            self.count_val = 0;
            self.active_leases = 0;
            self.dial_cursor = 0;
            self.next_lease_id = 1;
            self.stats_val = .{};
            for (&self.entries) |*entry| entry.* = .{};
            self.initialized = true;
            assert(self.count_val == 0 and self.active_leases == 0);
            assert(self.next_lease_id == 1);
        }

        /// Clears all entries and active leases while preserving config and lease monotonicity.
        pub fn clear(self: *Self) void {
            assert(self.initialized);
            for (&self.entries) |*entry| entry.* = .{};
            self.count_val = 0;
            self.active_leases = 0;
            self.dial_cursor = 0;
            if (self.next_lease_id < std.math.maxInt(u64)) self.next_lease_id += 1;
            assert(self.count_val == 0 and self.active_leases == 0);
        }

        /// Returns total tracked peers (`0..=max_peers`).
        pub fn count(self: *const Self) u16 {
            assert(self.initialized);
            assert(self.count_val <= capacity);
            return self.count_val;
        }

        /// Returns currently leased outbound peers (`dialing + connected`).
        pub fn active_count(self: *const Self) u16 {
            assert(self.initialized);
            assert(self.active_leases <= self.config.max_active_leases);
            return self.active_leases;
        }

        /// Returns how many tracked peers are currently eligible to be dialed under policy.
        pub fn dialable_count(self: *const Self) u16 {
            assert(self.initialized);
            var n: u16 = 0;
            for (&self.entries) |*entry| {
                if (entry.occupied and self.is_dialable(entry)) n += 1;
            }
            assert(n <= self.count_val);
            return n;
        }

        /// Returns cumulative operational and security counters.
        pub fn stats(self: *const Self) Stats {
            assert(self.initialized);
            assert(self.count_val <= capacity);
            return self.stats_val;
        }

        /// Looks up a tracked peer by authenticated `NodeId`.
        pub fn lookup_by_node_id(self: *const Self, node_id: NodeId) ?PeerView {
            assert(self.initialized);
            const idx = self.find_by_node_id(node_id) orelse return null;
            const entry = &self.entries[idx];
            assert(entry.occupied);
            return entry.view();
        }

        /// Looks up a tracked peer by canonical `Endpoint`.
        pub fn lookup_by_endpoint(self: *const Self, endpoint: Endpoint) ?PeerView {
            assert(self.initialized);
            const idx = self.find_by_endpoint(endpoint) orelse return null;
            const entry = &self.entries[idx];
            assert(entry.occupied);
            return entry.view();
        }

        /// Adds or upgrades an operator-configured seed `(node_id, endpoint)`.
        pub fn add_seed(
            self: *Self,
            node_id: NodeId,
            endpoint: Endpoint,
            now_ms: u64,
        ) Error!void {
            assert(self.initialized);
            try addr.validate_node_id(node_id, self.config.self_node_id);
            try endpoint.validate(self.config.scope);

            const by_id = self.find_by_node_id(node_id);
            const by_ep = self.find_by_endpoint(endpoint);
            if (by_id) |idx_id| {
                if (by_ep) |idx_ep| {
                    if (idx_ep != idx_id) return error.EndpointConflict;
                }
                try self.upgrade_existing_seed(idx_id, endpoint, now_ms);
                return;
            }
            if (by_ep) |idx_ep| {
                const other = &self.entries[idx_ep];
                if (other.state != .idle or other.origin == .seed or other.trust == .proven) {
                    return error.EndpointConflict;
                }
                self.evict_slot(idx_ep);
            }
            const slot_idx = self.acquire_slot_for_seed() orelse return error.BookFull;
            self.insert_entry(slot_idx, node_id, endpoint, .seed, .seed, now_ms);
            self.stats_val.seeds_added +|= 1;
            assert(self.count_val <= capacity);
        }

        /// Admits a dynamically learned peer as `.untrusted` (inactive for dialing by default).
        pub fn learn_peer(
            self: *Self,
            node_id: NodeId,
            endpoint: Endpoint,
            now_ms: u64,
        ) Error!LearnOutcome {
            assert(self.initialized);
            try addr.validate_node_id(node_id, self.config.self_node_id);
            try endpoint.validate(self.config.scope);

            const by_id = self.find_by_node_id(node_id);
            const by_ep = self.find_by_endpoint(endpoint);
            if (by_id) |idx_id| {
                if (by_ep == idx_id) return .already_known;
                return error.IdentityConflict;
            }
            if (by_ep != null) return error.EndpointConflict;

            const slot_idx = self.acquire_slot_for_learned() orelse return error.BookFull;
            self.insert_entry(slot_idx, node_id, endpoint, .learned, .untrusted, now_ms);
            self.stats_val.learned_added +|= 1;
            assert(self.count_val <= capacity);
            return .inserted;
        }

        /// Removes an idle peer by `node_id`; rejects removal while a lease is active.
        pub fn remove_peer(self: *Self, node_id: NodeId) Error!void {
            assert(self.initialized);
            const idx = self.find_by_node_id(node_id) orelse return error.NotFound;
            const entry = &self.entries[idx];
            if (entry.state != .idle) return error.PeerBusy;
            assert(self.count_val > 0);
            entry.* = .{};
            self.count_val -= 1;
            assert(self.find_by_node_id(node_id) == null);
        }

        /// Clears quarantine and backoff on a known peer (does not promote untrusted peers).
        pub fn clear_quarantine(self: *Self, node_id: NodeId, now_ms: u64) Error!void {
            assert(self.initialized);
            const idx = self.find_by_node_id(node_id) orelse return error.NotFound;
            const entry = &self.entries[idx];
            if (entry.state != .idle) return error.PeerBusy;
            entry.quarantined = false;
            entry.fail_streak = 0;
            entry.next_attempt_ms = now_ms;
            assert(!entry.quarantined and entry.fail_streak == 0);
        }

        /// Expires any `.dialing` leases that have exceeded `dial_timeout_ms` at `now_ms`.
        pub fn expire_leases(self: *Self, now_ms: u64) u16 {
            assert(self.initialized);
            var expired: u16 = 0;
            for (&self.entries) |*entry| {
                if (!entry.occupied or entry.state != .dialing) continue;
                if (now_ms -| entry.lease_started_ms < self.config.dial_timeout_ms) continue;
                self.release_entry_with_failure(entry, .lease_expired, now_ms);
                self.stats_val.leases_expired +|= 1;
                expired += 1;
            }
            assert(self.active_leases <= self.config.max_active_leases);
            return expired;
        }

        /// Selects the next fair, ready, policy-eligible peer and issues a monotonic `DialLease`.
        pub fn select_next_dial(self: *Self, now_ms: u64) Error!?DialLease {
            assert(self.initialized);
            _ = self.expire_leases(now_ms);
            if (self.active_leases >= self.config.max_active_leases) return null;
            if (self.next_lease_id == std.math.maxInt(u64)) return error.LeaseExhausted;

            const chosen = self.pick_fair_ready_slot(now_ms) orelse return null;
            const entry = &self.entries[chosen];
            assert(entry.occupied and entry.state == .idle);
            assert(self.is_dialable(entry));

            const lease_id = self.next_lease_id;
            self.next_lease_id += 1;
            entry.state = .dialing;
            entry.lease_id = lease_id;
            entry.lease_started_ms = now_ms;
            entry.connected_since_ms = 0;
            entry.proven_in_lease = false;
            entry.last_attempt_ms = now_ms;
            self.active_leases += 1;
            self.dial_cursor = @intCast((@as(u32, chosen) + 1) % capacity);
            self.stats_val.dials_issued +|= 1;

            assert(self.active_leases <= self.config.max_active_leases);
            return .{
                .lease_id = lease_id,
                .node_id = entry.node_id,
                .endpoint = entry.endpoint,
                .origin = entry.origin,
                .trust = entry.trust,
                .issued_ms = now_ms,
                .deadline_ms = now_ms +| self.config.dial_timeout_ms,
            };
        }

        /// Verifies the authenticated remote `NodeId` for a dialing lease, failing closed on
        /// mismatch (revoking the lease, quarantining/demoting the entry, returning an error).
        pub fn on_connected(
            self: *Self,
            lease_id: u64,
            remote_node_id: NodeId,
            now_ms: u64,
        ) Error!void {
            assert(self.initialized);
            const idx = self.find_by_lease(lease_id) orelse {
                self.stats_val.stale_fenced +|= 1;
                return error.StaleLease;
            };
            const entry = &self.entries[idx];
            if (entry.state != .dialing) {
                self.stats_val.stale_fenced +|= 1;
                return error.InvalidLeaseState;
            }
            if (!addr.node_id_eql_ct(remote_node_id, entry.node_id)) {
                self.apply_key_mismatch(entry, now_ms);
                return error.UnexpectedRemoteKey;
            }
            entry.state = .connected;
            entry.connected_since_ms = now_ms;
            self.stats_val.dials_connected +|= 1;
            assert(entry.state == .connected and entry.lease_id == lease_id);
        }

        /// Marks an authenticated connected lease as proven, clearing backoff and quarantine.
        pub fn on_success(self: *Self, lease_id: u64, now_ms: u64) Error!void {
            assert(self.initialized);
            const idx = self.find_by_lease(lease_id) orelse {
                self.stats_val.stale_fenced +|= 1;
                return error.StaleLease;
            };
            const entry = &self.entries[idx];
            if (entry.state != .connected) {
                self.stats_val.stale_fenced +|= 1;
                return error.InvalidLeaseState;
            }
            entry.trust = .proven;
            entry.quarantined = false;
            entry.proven_in_lease = true;
            entry.fail_streak = 0;
            entry.success_count +|= 1;
            entry.last_success_ms = now_ms;
            self.stats_val.dials_proven +|= 1;
            assert(entry.trust == .proven and entry.success_count >= 1);
        }

        /// Releases a dialing or connected lease with explicit stale-lease fencing and backoff.
        pub fn on_disconnected(
            self: *Self,
            lease_id: u64,
            reason: FailureReason,
            now_ms: u64,
        ) Error!void {
            assert(self.initialized);
            const idx = self.find_by_lease(lease_id) orelse {
                self.stats_val.stale_fenced +|= 1;
                return error.StaleLease;
            };
            const entry = &self.entries[idx];
            assert(entry.state != .idle);
            if (reason == .key_mismatch) {
                self.apply_key_mismatch(entry, now_ms);
                return;
            }
            self.release_entry_with_failure(entry, reason, now_ms);
            assert(entry.state == .idle and entry.lease_id == 0);
        }

        /// Returns the earliest monotonic wakeup timestamp (backoff ready or dial timeout).
        pub fn next_dial_at_ms(self: *const Self) ?u64 {
            assert(self.initialized);
            var earliest: ?u64 = null;
            const can_dial_more = self.active_leases < self.config.max_active_leases;
            for (&self.entries) |*entry| {
                if (!entry.occupied) continue;
                const cand: ?u64 = switch (entry.state) {
                    .dialing => entry.lease_started_ms +| self.config.dial_timeout_ms,
                    .connected => null,
                    .idle => if (can_dial_more and self.is_dialable(entry))
                        entry.next_attempt_ms
                    else
                        null,
                };
                if (cand) |t| {
                    earliest = if (earliest) |cur| @min(cur, t) else t;
                }
            }
            assert(self.count_val > 0 or earliest == null);
            return earliest;
        }

        /// Encodes a deterministic canonical snapshot sorted by `node_id` with BLAKE2b-256 MAC.
        pub fn encode_snapshot(
            self: *const Self,
            out: []u8,
            now_ms: u64,
        ) Error![]const u8 {
            assert(self.initialized);
            var order: [capacity]u16 = undefined;
            var n: u16 = 0;
            for (&self.entries, 0..) |*entry, i| {
                if (!entry.occupied) continue;
                order[n] = @intCast(i);
                n += 1;
            }
            assert(n == self.count_val);
            self.sort_indices_by_node_id(order[0..n]);

            var records: [capacity]codec.Record = undefined;
            for (0..n) |i| {
                const entry = &self.entries[order[i]];
                records[i] = .{
                    .node_id = entry.node_id,
                    .endpoint = entry.endpoint,
                    .origin = entry.origin,
                    .trust = entry.trust,
                    .quarantined = entry.quarantined,
                    .fail_streak = entry.fail_streak,
                    .success_count = entry.success_count,
                    .key_mismatch_count = entry.key_mismatch_count,
                    .last_success_ms = entry.last_success_ms,
                    .last_attempt_ms = entry.last_attempt_ms,
                    .backoff_until_ms = @max(entry.next_attempt_ms, now_ms),
                    .added_ms = entry.added_ms,
                };
            }
            return codec.encode(out, .{
                .network = self.config.network,
                .scope = self.config.scope,
                .saved_at_ms = now_ms,
            }, records[0..n]);
        }

        /// Atomically verifies and restores a canonical snapshot for warm start (no live leases).
        pub fn restore_snapshot(self: *Self, bytes: []const u8, now_ms: u64) Error!u16 {
            assert(self.initialized);
            var records: [capacity]codec.Record = undefined;
            const hdr = try codec.decode(
                bytes,
                self.config.network,
                self.config.scope,
                self.config.self_node_id,
                &records,
            );
            assert(hdr.count <= capacity);

            // Atomic swap only after full digest + schema + dedup verification succeeded.
            self.clear();
            for (0..hdr.count) |i| {
                const rec = &records[i];
                const max_rem = if (rec.quarantined)
                    self.config.key_mismatch_backoff_ms
                else
                    self.config.max_backoff_ms;
                self.entries[i] = .{
                    .occupied = true,
                    .node_id = rec.node_id,
                    .endpoint = rec.endpoint,
                    .origin = rec.origin,
                    .trust = rec.trust,
                    .state = .idle,
                    .quarantined = rec.quarantined,
                    .fail_streak = @min(rec.fail_streak, max_fail_streak),
                    .success_count = rec.success_count,
                    .key_mismatch_count = rec.key_mismatch_count,
                    .last_success_ms = codec.rebase_past_ms(
                        rec.last_success_ms,
                        hdr.saved_at_ms,
                        now_ms,
                    ),
                    .last_attempt_ms = codec.rebase_past_ms(
                        rec.last_attempt_ms,
                        hdr.saved_at_ms,
                        now_ms,
                    ),
                    .next_attempt_ms = codec.rebase_backoff_ms(
                        rec.backoff_until_ms,
                        hdr.saved_at_ms,
                        now_ms,
                        max_rem,
                    ),
                    .added_ms = codec.rebase_past_ms(rec.added_ms, hdr.saved_at_ms, now_ms),
                };
            }
            self.count_val = hdr.count;
            assert(self.active_leases == 0);
            assert(self.count_val == hdr.count);
            return hdr.count;
        }

        fn validate_config(config: Config) Error!void {
            if (config.self_node_id) |own| {
                if (addr.is_zero_node_id(own)) return error.InvalidNodeId;
            }
            if (config.max_active_leases == 0 or config.max_active_leases > capacity) {
                return error.InvalidConfig;
            }
            if (config.base_backoff_ms == 0 or config.max_backoff_ms < config.base_backoff_ms) {
                return error.InvalidConfig;
            }
            if (config.key_mismatch_backoff_ms < config.max_backoff_ms) {
                return error.InvalidConfig;
            }
            if (config.dial_timeout_ms == 0 or config.jitter_pct > max_jitter_pct) {
                return error.InvalidConfig;
            }
            assert(config.max_active_leases <= capacity);
            assert(config.jitter_pct <= max_jitter_pct);
        }

        fn is_dialable(self: *const Self, entry: *const Entry) bool {
            assert(entry.occupied);
            return switch (entry.trust) {
                .proven => blk: {
                    assert(!entry.quarantined);
                    break :blk true;
                },
                .seed => !entry.quarantined or self.config.allow_quarantined_seed_retry,
                .untrusted => self.config.allow_untrusted_dial and !entry.quarantined,
            };
        }

        fn upgrade_existing_seed(
            self: *Self,
            idx: u16,
            endpoint: Endpoint,
            now_ms: u64,
        ) Error!void {
            const entry = &self.entries[idx];
            assert(entry.occupied);
            if (!entry.endpoint.eql(endpoint)) {
                if (entry.state != .idle) return error.PeerBusy;
                entry.endpoint = endpoint;
                entry.trust = .seed;
                entry.next_attempt_ms = now_ms;
            } else if (entry.trust == .untrusted) {
                entry.trust = .seed;
            }
            entry.origin = .seed;
            entry.quarantined = false;
            assert(entry.origin == .seed and entry.trust != .untrusted);
        }

        fn insert_entry(
            self: *Self,
            idx: u16,
            node_id: NodeId,
            endpoint: Endpoint,
            origin: Origin,
            trust: Trust,
            now_ms: u64,
        ) void {
            const entry = &self.entries[idx];
            assert(!entry.occupied);
            entry.* = .{
                .occupied = true,
                .node_id = node_id,
                .endpoint = endpoint,
                .origin = origin,
                .trust = trust,
                .state = .idle,
                .next_attempt_ms = now_ms,
                .added_ms = now_ms,
            };
            self.count_val += 1;
            assert(self.count_val <= capacity);
        }

        fn evict_slot(self: *Self, idx: u16) void {
            const entry = &self.entries[idx];
            assert(entry.occupied and entry.state == .idle);
            assert(entry.origin == .learned and entry.trust == .untrusted);
            entry.* = .{};
            self.count_val -= 1;
            self.stats_val.evictions +|= 1;
        }

        fn acquire_slot_for_seed(self: *Self) ?u16 {
            if (self.find_empty()) |idx| return idx;
            const victim = self.find_eviction_victim(false) orelse return null;
            self.evict_slot(victim);
            assert(!self.entries[victim].occupied);
            return victim;
        }

        fn acquire_slot_for_learned(self: *Self) ?u16 {
            if (self.find_empty()) |idx| return idx;
            const victim = self.find_eviction_victim(true) orelse return null;
            self.evict_slot(victim);
            assert(!self.entries[victim].occupied);
            return victim;
        }

        fn find_eviction_victim(self: *const Self, require_failed: bool) ?u16 {
            var best: ?u16 = null;
            for (&self.entries, 0..) |*entry, i| {
                if (!entry.occupied or entry.state != .idle) continue;
                if (entry.origin != .learned or entry.trust != .untrusted) continue;
                if (require_failed and !entry.quarantined and entry.fail_streak == 0) continue;
                const idx: u16 = @intCast(i);
                if (best) |cur| {
                    if (is_worse_victim(entry, &self.entries[cur])) best = idx;
                } else {
                    best = idx;
                }
            }
            if (best) |b| assert(self.entries[b].trust == .untrusted);
            assert(self.count_val <= capacity);
            return best;
        }

        fn is_worse_victim(cand: *const Entry, cur: *const Entry) bool {
            assert(cand.occupied and cur.occupied);
            if (cand.quarantined != cur.quarantined) return cand.quarantined;
            if (cand.fail_streak != cur.fail_streak) return cand.fail_streak > cur.fail_streak;
            assert(cand.trust == .untrusted and cur.trust == .untrusted);
            return cand.added_ms < cur.added_ms;
        }

        fn pick_fair_ready_slot(self: *const Self, now_ms: u64) ?u16 {
            assert(self.dial_cursor < capacity);
            var untrusted_fallback: ?u16 = null;
            for (0..capacity) |step| {
                const idx: u16 = @intCast((@as(u32, self.dial_cursor) + step) % capacity);
                const entry = &self.entries[idx];
                if (!entry.occupied or entry.state != .idle) continue;
                if (!self.is_dialable(entry)) continue;
                if (now_ms < entry.next_attempt_ms) continue;
                if (entry.trust != .untrusted) return idx;
                if (untrusted_fallback == null) untrusted_fallback = idx;
            }
            assert(untrusted_fallback == null or self.config.allow_untrusted_dial);
            return untrusted_fallback;
        }

        fn apply_key_mismatch(self: *Self, entry: *Entry, now_ms: u64) void {
            assert(entry.occupied and entry.state != .idle);
            assert(self.active_leases > 0);
            const was_dialing = entry.state == .dialing;
            entry.state = .idle;
            entry.lease_id = 0;
            entry.proven_in_lease = false;
            self.active_leases -= 1;
            entry.quarantined = true;
            entry.key_mismatch_count +|= 1;
            entry.fail_streak = @min(max_fail_streak, entry.fail_streak +| 4);
            entry.trust = if (entry.origin == .seed) .seed else .untrusted;
            entry.next_attempt_ms = now_ms +| self.config.key_mismatch_backoff_ms;
            self.stats_val.key_mismatches +|= 1;
            if (was_dialing) {
                self.stats_val.dials_failed +|= 1;
            } else {
                self.stats_val.disconnects +|= 1;
            }
        }

        fn release_entry_with_failure(
            self: *Self,
            entry: *Entry,
            reason: FailureReason,
            now_ms: u64,
        ) void {
            assert(entry.occupied and entry.state != .idle);
            assert(self.active_leases > 0);
            const was_connected = entry.state == .connected;
            const stable = entry.proven_in_lease or
                (was_connected and now_ms -| entry.connected_since_ms >=
                    self.config.min_stable_session_ms);
            entry.state = .idle;
            entry.lease_id = 0;
            entry.proven_in_lease = false;
            self.active_leases -= 1;
            if (was_connected) {
                self.stats_val.disconnects +|= 1;
            } else {
                self.stats_val.dials_failed +|= 1;
            }

            if (reason == .clean and stable) {
                entry.fail_streak = 0;
                entry.next_attempt_ms = now_ms +| self.config.clean_reconnect_ms;
                return;
            }
            const step: u16 = if (reason == .protocol) 2 else 1;
            entry.fail_streak = @min(max_fail_streak, entry.fail_streak +| step);
            entry.next_attempt_ms = now_ms +| self.compute_backoff_ms(entry.fail_streak);
        }

        fn compute_backoff_ms(self: *Self, streak: u16) u64 {
            assert(streak >= 1 and streak <= max_fail_streak);
            const shift: u6 = @intCast(@min(streak - 1, 20));
            const factor: u64 = @as(u64, 1) << shift;
            const raw = @min(self.config.max_backoff_ms, self.config.base_backoff_ms *| factor);
            const span = (raw * @as(u64, self.config.jitter_pct)) / 100;
            const jitter: u64 = if (span > 0) self.rng.next() % (span + 1) else 0;
            const delay = @min(self.config.max_backoff_ms, raw +| jitter);
            assert(delay >= self.config.base_backoff_ms);
            assert(delay <= self.config.max_backoff_ms);
            return delay;
        }

        fn sort_indices_by_node_id(self: *const Self, order: []u16) void {
            assert(order.len <= capacity);
            if (order.len <= 1) return;
            for (1..order.len) |i| {
                const key_idx = order[i];
                const key_id = self.entries[key_idx].node_id;
                var j = i;
                while (j > 0) : (j -= 1) {
                    const prev_id = self.entries[order[j - 1]].node_id;
                    if (addr.node_id_order(prev_id, key_id) != .gt) break;
                    order[j] = order[j - 1];
                }
                order[j] = key_idx;
            }
            assert(addr.node_id_order(
                self.entries[order[0]].node_id,
                self.entries[order[order.len - 1]].node_id,
            ) == .lt);
        }

        fn find_empty(self: *const Self) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.entries, 0..) |*entry, i| {
                if (!entry.occupied) return @intCast(i);
            }
            assert(self.count_val == capacity);
            return null;
        }

        fn find_by_node_id(self: *const Self, node_id: NodeId) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.entries, 0..) |*entry, i| {
                if (entry.occupied and std.mem.eql(u8, &entry.node_id, &node_id)) {
                    return @intCast(i);
                }
            }
            assert(self.initialized);
            return null;
        }

        fn find_by_endpoint(self: *const Self, endpoint: Endpoint) ?u16 {
            assert(self.count_val <= capacity);
            for (&self.entries, 0..) |*entry, i| {
                if (entry.occupied and entry.endpoint.eql(endpoint)) return @intCast(i);
            }
            assert(self.initialized);
            return null;
        }

        fn find_by_lease(self: *const Self, lease_id: u64) ?u16 {
            assert(self.active_leases <= self.config.max_active_leases);
            if (lease_id == 0) return null;
            for (&self.entries, 0..) |*entry, i| {
                if (entry.occupied and entry.state != .idle and entry.lease_id == lease_id) {
                    return @intCast(i);
                }
            }
            assert(self.initialized);
            return null;
        }
    };
}

const testing = std.testing;

test {
    testing.refAllDecls(addr);
    testing.refAllDecls(codec);
    testing.refAllDecls(@import("book_test.zig"));
}
