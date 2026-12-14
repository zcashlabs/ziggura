//! Bounded in-memory book for verified Zakura v2 discovery signed node records.
//!
//! Stores owned copies of signed wire records keyed solely by 32-byte authenticated `node_id`
//! (never by IP), enforces trusted author identity on `Hello`, monotonic sequence ordering and
//! equivocation conflict rejection, expiry/TTL bounds, address scope (`public_only`,
//! `local_allowed`, `loopback_only`), per-relay quotas, epoch-keyed disclosure windows, fair
//! in-window rotation, and bounded `Peers` response byte budgets.
//!
//! Provenance: Zakura discovery v2 (`zakura-network/src/zakura/discovery/{protocol,wire,state}.rs`,
//! MIT OR Apache-2.0): 600s epoch, `"ZkDiscWindowV1__"`, 32-record / 67,562-byte response caps,
//! RFC 1918/3849/3879/4193/5737/6598/6890 address filters, and `src/wire/discovery/record.zig`.
//! Zero heap allocation, zero I/O, zero dialing, zero recursion, pointer-only state handling.

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;

pub const max_response_records: u16 = 32;
pub const max_wanted_services: u8 = 8;
pub const max_excluded_node_ids: u16 = 256;
pub const max_addrs_per_record: u8 = 8;
pub const max_services_per_record: u8 = 8;
pub const max_service_id_bytes: u8 = 32;
pub const default_max_response_bytes: u32 = 2 + 12 * 5_630;
pub const disclosure_epoch_secs: u64 = 10 * 60;
pub const default_max_record_ttl_secs: u64 = 24 * 60 * 60;

const disclosure_window_personal: [16]u8 = "ZkDiscWindowV1__".*;
const disclosure_shuffle_personal: [16]u8 = "ZkDiscShufV1____".*;

comptime {
    assert(max_response_records == 32 and max_wanted_services == 8);
    assert(max_excluded_node_ids == 256 and default_max_response_bytes == 67_562);
    assert(disclosure_epoch_secs == 600 and disclosure_window_personal.len == 16);
}

/// Allowed direct address scope for untrusted peer/relayed records and served responses.
pub const AddressScope = enum(u8) {
    public_only = 0, // Globally routable IPv4/IPv6 with non-zero port (Mainnet/Testnet)
    local_allowed = 1, // Public plus loopback, RFC 1918 private, and IPv6 ULA (fc00::/7)
    loopback_only = 2, // Strictly loopback (127/8, ::1, ::ffff:127/104) with non-zero port

    pub fn allows(self: AddressScope, addr: std.net.Address) bool {
        const port = addr.getPort();
        assert(addr.any.family == std.posix.AF.INET or addr.any.family == std.posix.AF.INET6 or
            port == 0 or port > 0);
        if (port == 0) return false;
        const ok = switch (self) {
            .public_only => is_public_addr(addr),
            .local_allowed => is_public_addr(addr) or is_local_addr(addr),
            .loopback_only => is_loopback_addr(addr),
        };
        assert(!ok or port != 0);
        return ok;
    }
};

pub const Error = error{
    RecordInvalid,
    AuthorMismatch,
    SelfRecord,
    Expired,
    FarFutureExpiry,
    NoUsableAddress,
    AddressOutOfScope,
    InvalidService,
    SequenceConflict,
    RelayQuotaExceeded,
    BookFull,
    RecordTooLarge,
    InvalidQuery,
};

pub const IngestOutcome = enum(u8) { added = 0, updated = 1, unchanged = 2, ignored_older = 3 };
pub const Config = struct {
    local_node_id: [32]u8,
    disclosure_key: [32]u8,
    scope: AddressScope = .public_only,
    max_record_ttl_secs: u64 = default_max_record_ttl_secs,
    max_records_per_relay: u16 = 32,
    window_size: u16 = max_response_records,
};
pub const SelectQuery = struct {
    requester: [32]u8,
    now: u64,
    limit: u16 = max_response_records,
    max_response_bytes: u32 = default_max_response_bytes,
    wanted_services: []const []const u8 = &.{},
    exclude_node_ids: []const [32]u8 = &.{},
    confirmed_only: bool = true,
};
pub const SelectResult = struct {
    count: u16 = 0,
    payload_bytes: u32 = 2,
    window_len: u16 = 0,
    epoch: u64 = 0,
};

/// Production `Book(capacity)` bound directly to `src/wire/discovery/record.zig`.
pub fn Book(comptime capacity: u16) type {
    return BookWith(@import("../../wire/root.zig").discovery.record, capacity);
}

/// Generic bounded discovery book parameterized over a `discovery_record`-compatible module.
pub fn BookWith(comptime RecordMod: type, comptime capacity: u16) type {
    comptime {
        assert(capacity >= 1);
        assert(@hasDecl(RecordMod, "Record") and @hasDecl(RecordMod, "Context"));
        assert(@hasDecl(RecordMod, "max_record_bytes") and @hasDecl(RecordMod, "verify"));
        assert(@hasDecl(RecordMod, "valid_service"));
        assert(RecordMod.max_record_bytes >= 64 and RecordMod.max_record_bytes <= 65_536);
        assert(@FieldType(RecordMod.Record, "node_id") == [32]u8);
        assert(@FieldType(RecordMod.Record, "raw") == []const u8);
        assert(@FieldType(RecordMod.Record, "addr_count") == u8);
        assert(@FieldType(RecordMod.Record, "service_count") == u8);
        assert(@FieldType(RecordMod.Record, "sequence") == u64);
        assert(@FieldType(RecordMod.Record, "expires") == u64);
    }

    const max_raw: usize = RecordMod.max_record_bytes;
    const max_peers_bytes: u32 = 2 + @as(u32, max_response_records) * RecordMod.max_record_bytes;

    return struct {
        const Self = @This();
        pub const max_capacity: u16 = capacity;
        pub const max_record_bytes: u32 = RecordMod.max_record_bytes;

        /// Owned in-memory entry storing the verified wire record and normalized metadata.
        pub const Entry = struct {
            occupied: bool = false,
            confirmed: bool = false,
            is_local: bool = false,
            node_id: [32]u8 = @splat(0),
            has_relay: bool = false,
            relay_id: [32]u8 = @splat(0),
            sequence: u64 = 0,
            expires: u64 = 0,
            last_seen: u64 = 0,
            addr_count: u8 = 0,
            addrs: [max_addrs_per_record]std.net.Address = undefined,
            service_count: u8 = 0,
            service_lens: [max_services_per_record]u8 = @splat(0),
            services: [max_services_per_record][max_service_id_bytes]u8 = undefined,
            raw_len: u32 = 0,
            raw_buf: [max_raw]u8 = undefined,

            pub fn raw(self: *const Entry) []const u8 {
                assert(self.occupied);
                assert(self.raw_len <= max_raw);
                return self.raw_buf[0..self.raw_len];
            }

            pub fn service_at(self: *const Entry, index: u8) []const u8 {
                assert(index < self.service_count);
                const len = self.service_lens[index];
                assert(len <= max_service_id_bytes);
                return self.services[index][0..len];
            }

            pub fn advertises_all(self: *const Entry, wanted: []const []const u8) bool {
                assert(self.service_count <= max_services_per_record);
                assert(wanted.len <= max_wanted_services);
                for (wanted) |need| {
                    var found = false;
                    var i: u8 = 0;
                    while (i < self.service_count) : (i += 1) {
                        if (std.mem.eql(u8, self.service_at(i), need)) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) return false;
                }
                return true;
            }
        };

        config: Config = undefined,
        entries: [capacity]Entry = undefined,
        live_count: u16 = 0,
        local_entry: Entry = undefined,
        has_local: bool = false,
        generation: u64 = 0,
        rotation: u32 = 0,
        conflict_count: u64 = 0,
        snapshot_valid: bool = false,
        snapshot_confirmed_only: bool = true,
        snapshot_epoch: u64 = 0,
        snapshot_generation: u64 = 0,
        snapshot_len: u16 = 0,
        snapshot_ids: [capacity][32]u8 = undefined,

        /// Initializes `self` in place with zero heap allocation and no stack copies.
        pub fn init(self: *Self, config: Config) void {
            self.config = config;
            self.config.window_size = @min(
                @min(@max(config.window_size, 1), max_response_records),
                capacity,
            );
            self.live_count = 0;
            self.has_local = false;
            self.local_entry.occupied = false;
            self.generation = 0;
            self.rotation = 0;
            self.conflict_count = 0;
            self.snapshot_valid = false;
            self.snapshot_confirmed_only = true;
            self.snapshot_epoch = 0;
            self.snapshot_generation = 0;
            self.snapshot_len = 0;
            for (&self.entries) |*e| e.occupied = false;
            assert(self.live_count == 0);
            assert(self.config.window_size >= 1);
            assert(self.config.window_size <= capacity);
        }

        pub fn count(self: *const Self) u16 {
            assert(self.live_count <= capacity);
            assert(self.snapshot_len <= capacity);
            return self.live_count;
        }

        pub fn local_record(self: *const Self) ?*const Entry {
            assert(!self.has_local or self.local_entry.occupied);
            assert(!self.has_local or self.local_entry.is_local);
            return if (self.has_local) &self.local_entry else null;
        }

        pub fn get(self: *const Self, node_id: [32]u8) ?*const Entry {
            const slot = self.find_slot(node_id) orelse return null;
            const entry = &self.entries[slot];
            assert(entry.occupied);
            assert(std.mem.eql(u8, &entry.node_id, &node_id));
            return entry;
        }

        /// Verifies and stores the local node's own signed record (must match `local_node_id`).
        pub fn ingest_local(
            self: *Self,
            raw_bytes: []const u8,
            ctx: RecordMod.Context,
        ) Error!IngestOutcome {
            const rec = try self.verify_and_check_common(raw_bytes, ctx, true);
            if (!std.mem.eql(u8, &rec.node_id, &self.config.local_node_id)) {
                return error.AuthorMismatch;
            }
            if (self.has_local) {
                const outcome = try check_sequence_transition(
                    &self.local_entry,
                    &rec,
                    raw_bytes,
                    ctx.now,
                    &self.conflict_count,
                );
                if (outcome == .ignored_older or outcome == .unchanged) {
                    self.local_entry.last_seen = @max(self.local_entry.last_seen, ctx.now);
                    return outcome;
                }
                write_entry(&self.local_entry, &rec, raw_bytes, ctx.now, true, true, null);
                assert(self.local_entry.is_local);
                return .updated;
            }
            write_entry(&self.local_entry, &rec, raw_bytes, ctx.now, true, true, null);
            self.has_local = true;
            assert(self.local_entry.occupied);
            return .added;
        }

        /// Verifies and ingests a first-party `Hello` record from an authenticated peer.
        pub fn ingest_hello(
            self: *Self,
            raw_bytes: []const u8,
            peer: [32]u8,
            ctx: RecordMod.Context,
        ) Error!IngestOutcome {
            const rec = try self.verify_and_check_common(raw_bytes, ctx, false);
            if (!std.mem.eql(u8, &rec.node_id, &peer)) return error.AuthorMismatch;
            if (std.mem.eql(u8, &rec.node_id, &self.config.local_node_id)) return error.SelfRecord;
            const out = try self.install_peer(&rec, raw_bytes, ctx.now, true, null);
            assert(self.live_count <= capacity);
            return out;
        }

        /// Verifies and ingests a third-party relayed record from `relay_peer`.
        pub fn ingest_relayed(
            self: *Self,
            raw_bytes: []const u8,
            relay_peer: [32]u8,
            ctx: RecordMod.Context,
        ) Error!IngestOutcome {
            const rec = try self.verify_and_check_common(raw_bytes, ctx, false);
            if (std.mem.eql(u8, &rec.node_id, &self.config.local_node_id)) return error.SelfRecord;
            const relay: ?[32]u8 = if (std.mem.eql(u8, &relay_peer, &rec.node_id))
                null
            else
                relay_peer;
            const out = try self.install_peer(&rec, raw_bytes, ctx.now, false, relay);
            assert(self.live_count <= capacity);
            return out;
        }

        /// Explicitly marks a stored non-expired peer record as confirmed (e.g. after a
        /// successful authenticated handshake to that `node_id`).
        pub fn confirm(self: *Self, node_id: [32]u8, now: u64) bool {
            const slot = self.find_slot(node_id) orelse return false;
            const entry = &self.entries[slot];
            if (entry.expires <= now) return false;
            if (!entry.confirmed) {
                entry.confirmed = true;
                self.generation += 1;
            }
            entry.last_seen = @max(entry.last_seen, now);
            assert(entry.confirmed);
            assert(entry.expires > now);
            return true;
        }

        pub fn prune_expired(self: *Self, now: u64) u16 {
            var pruned: u16 = 0;
            for (&self.entries) |*e| {
                if (e.occupied and e.expires <= now) {
                    e.occupied = false;
                    self.live_count -= 1;
                    pruned += 1;
                }
            }
            assert(self.live_count <= capacity and pruned <= capacity);
            return pruned;
        }

        pub fn select(self: *Self, query: SelectQuery, out: [][]const u8) Error!SelectResult {
            try validate_query(&query);
            self.refresh_snapshot(query.now, query.confirmed_only);
            const snap_len = self.snapshot_len;
            const epoch = query.now / disclosure_epoch_secs;
            if (snap_len == 0 or query.limit == 0 or out.len == 0) return .{ .epoch = epoch };

            const win_cap: u16 = @min(self.config.window_size, snap_len);
            const h_off = keyed_u64(
                self.config.disclosure_key,
                disclosure_window_personal,
                query.requester,
                epoch,
            );
            const base_off: u16 = @intCast(h_off % @as(u64, snap_len));
            const rot_off: u16 = @intCast(self.rotation % @as(u32, win_cap));
            self.rotation +%= 1;

            const eff_limit: usize = @min(@min(@as(usize, query.limit), out.len), win_cap);
            const max_bytes: u32 = @min(query.max_response_bytes, max_peers_bytes);
            var used_bytes: u32 = 2;
            var written: u16 = 0;
            var step: u16 = 0;
            while (step < win_cap and written < eff_limit) : (step += 1) {
                const in_win: u16 = (rot_off + step) % win_cap;
                const snap_idx: u16 = @intCast((@as(u32, base_off) + in_win) % snap_len);
                const id = self.snapshot_ids[snap_idx];
                if (std.mem.eql(u8, &id, &query.requester) or
                    std.mem.eql(u8, &id, &self.config.local_node_id) or
                    contains_id(query.exclude_node_ids, id)) continue;
                const entry = self.get(id) orelse continue;
                if (!self.is_selectable(entry, query.now, query.confirmed_only)) continue;
                if (!entry.advertises_all(query.wanted_services)) continue;
                const need = std.math.add(u32, used_bytes, entry.raw_len) catch continue;
                if (need > max_bytes) continue;
                out[written] = entry.raw();
                used_bytes = need;
                written += 1;
            }
            assert(used_bytes <= max_bytes or written == 0);
            assert(written <= eff_limit);
            return .{
                .count = written,
                .payload_bytes = used_bytes,
                .window_len = win_cap,
                .epoch = epoch,
            };
        }

        fn verify_and_check_common(
            self: *const Self,
            raw_bytes: []const u8,
            context: RecordMod.Context,
            is_local: bool,
        ) Error!RecordMod.Record {
            if (raw_bytes.len == 0 or raw_bytes.len > max_raw) return error.RecordTooLarge;
            const rec = RecordMod.verify(raw_bytes, context) catch |err| switch (err) {
                error.Expired => return error.Expired,
                error.FarFutureExpiry => return error.FarFutureExpiry,
                else => return error.RecordInvalid,
            };
            if (rec.raw.len != raw_bytes.len) return error.RecordInvalid;
            if (rec.expires <= context.now) return error.Expired;
            if (self.config.max_record_ttl_secs > 0) {
                if (rec.expires > context.now +| self.config.max_record_ttl_secs) {
                    return error.FarFutureExpiry;
                }
            }
            if (rec.addr_count > max_addrs_per_record or
                rec.service_count > max_services_per_record)
            {
                return error.RecordInvalid;
            }
            var si: u8 = 0;
            while (si < rec.service_count) : (si += 1) {
                const svc = rec.services[si];
                if (svc.len == 0 or svc.len > max_service_id_bytes or
                    !RecordMod.valid_service(svc))
                {
                    return error.InvalidService;
                }
            }
            if (!is_local) {
                if (rec.addr_count == 0) return error.NoUsableAddress;
                var ai: u8 = 0;
                while (ai < rec.addr_count) : (ai += 1) {
                    if (!self.config.scope.allows(rec.addrs[ai])) return error.AddressOutOfScope;
                }
            }
            assert(rec.expires > context.now);
            assert(rec.addr_count <= max_addrs_per_record);
            return rec;
        }

        fn install_peer(
            self: *Self,
            rec: *const RecordMod.Record,
            raw_bytes: []const u8,
            now: u64,
            confirmed: bool,
            relay: ?[32]u8,
        ) Error!IngestOutcome {
            assert(!std.mem.eql(u8, &rec.node_id, &self.config.local_node_id));
            if (self.find_slot(rec.node_id)) |slot| {
                const entry = &self.entries[slot];
                const outcome = try check_sequence_transition(
                    entry,
                    rec,
                    raw_bytes,
                    now,
                    &self.conflict_count,
                );
                if (outcome == .ignored_older) return .ignored_older;
                if (outcome == .unchanged) {
                    entry.last_seen = @max(entry.last_seen, now);
                    if (confirmed and !entry.confirmed) {
                        entry.confirmed = true;
                        entry.has_relay = false;
                        self.generation += 1;
                    }
                    return .unchanged;
                }
                const keep_confirmed = confirmed or
                    (entry.confirmed and entry.expires > now and same_addrs(entry, rec));
                const next_relay = if (keep_confirmed and !entry.has_relay) null else relay;
                write_entry(entry, rec, raw_bytes, now, keep_confirmed, false, next_relay);
                self.generation += 1;
                return .updated;
            }

            if (relay) |r| {
                try self.enforce_relay_quota(r, now);
            }
            const dst_slot = self.find_free_or_evict(now, confirmed) orelse return error.BookFull;
            write_entry(&self.entries[dst_slot], rec, raw_bytes, now, confirmed, false, relay);
            self.live_count += 1;
            self.generation += 1;
            assert(self.live_count <= capacity);
            return .added;
        }

        fn enforce_relay_quota(self: *Self, relay: [32]u8, now: u64) Error!void {
            const limit = self.config.max_records_per_relay;
            if (limit == 0) return error.RelayQuotaExceeded;
            var owned: u16 = 0;
            var expired_slot: ?u16 = null;
            for (0..capacity) |idx_u| {
                const e = &self.entries[idx_u];
                if (!e.occupied or !e.has_relay or !std.mem.eql(u8, &e.relay_id, &relay)) continue;
                if (e.expires <= now and expired_slot == null) expired_slot = @intCast(idx_u);
                owned += 1;
            }
            if (owned < limit) return;
            if (expired_slot) |slot| {
                self.entries[slot].occupied = false;
                self.live_count -= 1;
                assert(self.live_count < capacity);
                return;
            }
            assert(owned >= limit);
            return error.RelayQuotaExceeded;
        }

        fn find_slot(self: *const Self, node_id: [32]u8) ?u16 {
            for (0..capacity) |i| {
                const entry = &self.entries[i];
                if (entry.occupied and std.mem.eql(u8, &entry.node_id, &node_id)) {
                    return @intCast(i);
                }
            }
            assert(self.live_count <= capacity);
            assert(node_id.len == 32);
            return null;
        }

        fn find_free_or_evict(self: *Self, now: u64, incoming_confirmed: bool) ?u16 {
            var victim: ?u16 = null;
            var victim_rank: u8 = 255;
            var victim_seen: u64 = std.math.maxInt(u64);
            for (0..capacity) |idx_usize| {
                const i: u16 = @intCast(idx_usize);
                const e = &self.entries[i];
                if (!e.occupied) return i;
                const rank: u8 = if (e.expires <= now)
                    0
                else if (!e.confirmed)
                    1
                else if (incoming_confirmed)
                    2
                else
                    continue;
                const better = victim == null or rank < victim_rank or
                    (rank == victim_rank and (e.last_seen < victim_seen or
                        (e.last_seen == victim_seen and
                            std.mem.lessThan(u8, &e.node_id, &self.entries[victim.?].node_id))));
                if (better) {
                    victim = i;
                    victim_rank = rank;
                    victim_seen = e.last_seen;
                }
            }
            if (victim) |slot| {
                self.entries[slot].occupied = false;
                self.live_count -= 1;
                assert(self.live_count < capacity);
                return slot;
            }
            assert(self.live_count == capacity);
            return null;
        }

        fn is_selectable(self: *const Self, e: *const Entry, now: u64, confirmed_only: bool) bool {
            assert(e.occupied);
            if (e.expires <= now or (confirmed_only and !e.confirmed) or e.addr_count == 0) {
                return false;
            }
            for (e.addrs[0..e.addr_count]) |a| {
                if (!self.config.scope.allows(a)) return false;
            }
            assert(e.addr_count <= max_addrs_per_record);
            return true;
        }

        fn refresh_snapshot(self: *Self, now: u64, confirmed_only: bool) void {
            const epoch = now / disclosure_epoch_secs;
            if (self.snapshot_valid and self.snapshot_epoch == epoch and
                self.snapshot_confirmed_only == confirmed_only)
            {
                if (self.snapshot_len >= self.config.window_size or
                    self.snapshot_generation == self.generation) return;
            } else {
                self.snapshot_len = 0;
                self.snapshot_epoch = epoch;
                self.snapshot_confirmed_only = confirmed_only;
                self.snapshot_valid = true;
            }
            const max_add: u16 = if (self.snapshot_len == 0)
                capacity
            else
                self.config.window_size - self.snapshot_len;
            const cap_room: u16 = @min(capacity - self.snapshot_len, max_add);
            var added: u16 = 0;
            for (0..capacity) |i| {
                if (added >= cap_room) break;
                const e = &self.entries[i];
                if (!e.occupied or !self.is_selectable(e, now, confirmed_only)) continue;
                if (contains_id(self.snapshot_ids[0..self.snapshot_len], e.node_id)) continue;
                assert(self.snapshot_len < capacity);
                self.snapshot_ids[self.snapshot_len] = e.node_id;
                self.snapshot_len += 1;
                added += 1;
            }
            if (self.snapshot_len > 1 and added == self.snapshot_len) {
                const slice = self.snapshot_ids[0..self.snapshot_len];
                std.sort.heap([32]u8, slice, {}, node_id_less);
                shuffle_snapshot(slice, self.config.disclosure_key, epoch);
            }
            self.snapshot_generation = self.generation;
            assert(self.snapshot_len <= capacity and self.snapshot_epoch == epoch);
        }

        fn check_sequence_transition(
            entry: *const Entry,
            rec: *const RecordMod.Record,
            raw_bytes: []const u8,
            now: u64,
            conflicts: *u64,
        ) Error!IngestOutcome {
            assert(entry.occupied);
            assert(std.mem.eql(u8, &entry.node_id, &rec.node_id));
            if (entry.expires <= now) return .updated;
            if (rec.sequence < entry.sequence) return .ignored_older;
            if (rec.sequence == entry.sequence) {
                if (std.mem.eql(u8, entry.raw(), raw_bytes)) return .unchanged;
                conflicts.* +|= 1;
                return error.SequenceConflict;
            }
            return .updated;
        }

        fn write_entry(
            dst: *Entry,
            rec: *const RecordMod.Record,
            raw_bytes: []const u8,
            now: u64,
            confirmed: bool,
            is_local: bool,
            relay: ?[32]u8,
        ) void {
            assert(raw_bytes.len <= max_raw);
            assert(rec.addr_count <= max_addrs_per_record);
            dst.occupied = true;
            dst.confirmed = confirmed;
            dst.is_local = is_local;
            dst.node_id = rec.node_id;
            dst.has_relay = relay != null;
            dst.relay_id = relay orelse @splat(0);
            dst.sequence = rec.sequence;
            dst.expires = rec.expires;
            dst.last_seen = now;
            dst.addr_count = rec.addr_count;
            var ai: u8 = 0;
            while (ai < rec.addr_count) : (ai += 1) dst.addrs[ai] = rec.addrs[ai];
            dst.service_count = rec.service_count;
            var si: u8 = 0;
            while (si < rec.service_count) : (si += 1) {
                const svc = rec.services[si];
                dst.service_lens[si] = @intCast(svc.len);
                @memcpy(dst.services[si][0..svc.len], svc);
            }
            dst.raw_len = @intCast(raw_bytes.len);
            @memcpy(dst.raw_buf[0..raw_bytes.len], raw_bytes);
        }

        fn same_addrs(entry: *const Entry, rec: *const RecordMod.Record) bool {
            assert(entry.occupied and rec.addr_count <= max_addrs_per_record);
            if (entry.addr_count != rec.addr_count) return false;
            for (entry.addrs[0..entry.addr_count], rec.addrs[0..rec.addr_count]) |a, b| {
                if (!addr_equal(a, b)) return false;
            }
            return true;
        }
    };
}

fn validate_query(query: *const SelectQuery) Error!void {
    if (query.wanted_services.len > max_wanted_services or
        query.exclude_node_ids.len > max_excluded_node_ids or
        query.max_response_bytes < 2) return error.InvalidQuery;
    for (query.wanted_services) |svc| {
        if (svc.len == 0 or svc.len > max_service_id_bytes) return error.InvalidQuery;
    }
    assert(query.wanted_services.len <= max_wanted_services);
    assert(query.exclude_node_ids.len <= max_excluded_node_ids);
}

fn contains_id(list: []const [32]u8, id: [32]u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, &item, &id)) return true;
    }
    assert(id.len == 32 and list.len <= std.math.maxInt(u16));
    return false;
}

fn node_id_less(_: void, lhs: [32]u8, rhs: [32]u8) bool {
    assert(lhs.len == 32 and rhs.len == 32);
    return std.mem.lessThan(u8, &lhs, &rhs);
}

fn keyed_u64(key: [32]u8, personal: [16]u8, input: [32]u8, epoch: u64) u64 {
    var h = Blake2b256.init(.{ .key = &key, .context = personal });
    h.update(&input);
    var epoch_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &epoch_le, epoch, .little);
    h.update(&epoch_le);
    var out: [32]u8 = undefined;
    h.final(&out);
    assert(out.len == 32 and epoch_le.len == 8);
    return std.mem.readInt(u64, out[0..8], .little);
}

fn shuffle_snapshot(ids: [][32]u8, key: [32]u8, epoch: u64) void {
    assert(ids.len >= 2);
    var i: usize = ids.len - 1;
    while (i > 0) : (i -= 1) {
        var idx_buf: [32]u8 = @splat(0);
        std.mem.writeInt(u64, idx_buf[0..8], @intCast(i), .little);
        const r = keyed_u64(key, disclosure_shuffle_personal, idx_buf, epoch);
        std.mem.swap([32]u8, &ids[i], &ids[@intCast(r % (@as(u64, i) + 1))]);
    }
    assert(i == 0);
}

fn addr_equal(a: std.net.Address, b: std.net.Address) bool {
    if (a.any.family != b.any.family or a.getPort() != b.getPort()) return false;
    assert(a.getPort() == b.getPort());
    return switch (a.any.family) {
        std.posix.AF.INET => a.in.sa.addr == b.in.sa.addr,
        std.posix.AF.INET6 => std.mem.eql(u8, &a.in6.sa.addr, &b.in6.sa.addr),
        else => false,
    };
}

fn extract_v4(addr: std.net.Address) ?[4]u8 {
    if (addr.any.family == std.posix.AF.INET) {
        const bytes: [4]u8 = @bitCast(addr.in.sa.addr);
        assert(bytes.len == 4);
        return bytes;
    }
    if (addr.any.family == std.posix.AF.INET6) {
        const v6 = addr.in6.sa.addr;
        const prefix = [12]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        assert(prefix[11] == 0xff);
        if (std.mem.eql(u8, v6[0..12], &prefix)) return v6[12..16].*;
    }
    return null;
}

fn is_loopback_addr(addr: std.net.Address) bool {
    if (extract_v4(addr)) |v4| {
        assert(v4.len == 4);
        return v4[0] == 127;
    }
    if (addr.any.family == std.posix.AF.INET6) {
        const loop6 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        assert(loop6[15] == 1);
        return std.mem.eql(u8, &addr.in6.sa.addr, &loop6);
    }
    return false;
}

fn is_local_addr(addr: std.net.Address) bool {
    if (is_loopback_addr(addr)) return true;
    if (extract_v4(addr)) |v4| {
        assert(v4.len == 4);
        return v4[0] == 10 or (v4[0] == 172 and (v4[1] & 0xf0) == 16) or
            (v4[0] == 192 and v4[1] == 168);
    }
    if (addr.any.family == std.posix.AF.INET6) {
        assert(addr.in6.sa.addr.len == 16);
        return (addr.in6.sa.addr[0] & 0xfe) == 0xfc;
    }
    return false;
}

fn is_public_ipv4(v4: [4]u8) bool {
    assert(v4.len == 4 and @sizeOf(@TypeOf(v4)) == 4);
    if (v4[0] == 0 or v4[0] == 10 or v4[0] == 127 or v4[0] >= 224) return false;
    if (v4[0] == 100 and (v4[1] & 0xc0) == 64) return false; // RFC 6598 CGNAT
    if (v4[0] == 169 and v4[1] == 254) return false; // Link-local
    if (v4[0] == 172 and (v4[1] & 0xf0) == 16) return false; // RFC 1918
    if (v4[0] == 192 and v4[1] == 168) return false; // RFC 1918
    if (v4[0] == 192 and v4[1] == 0 and (v4[2] == 0 or v4[2] == 2)) return false;
    if (v4[0] == 198 and (v4[1] == 18 or v4[1] == 19)) return false; // Benchmarking
    if (v4[0] == 198 and v4[1] == 51 and v4[2] == 100) return false; // TEST-NET-2
    if (v4[0] == 203 and v4[1] == 0 and v4[2] == 113) return false; // TEST-NET-3
    return true;
}

fn is_public_addr(addr: std.net.Address) bool {
    if (extract_v4(addr)) |v4| return is_public_ipv4(v4);
    if (addr.any.family != std.posix.AF.INET6) return false;
    const v6 = addr.in6.sa.addr;
    assert(v6.len == 16);
    const unspec: [16]u8 = @splat(0);
    const loop = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    if (std.mem.eql(u8, &v6, &unspec) or std.mem.eql(u8, &v6, &loop)) return false;
    if (v6[0] == 0xff) return false; // Multicast
    if (v6[0] == 0xfe and (v6[1] & 0xc0) == 0x80) return false; // Link-local fe80::/10
    if (v6[0] == 0xfe and (v6[1] & 0xc0) == 0xc0) return false; // Site-local fec0::/10
    if ((v6[0] & 0xfe) == 0xfc) return false; // Unique-local fc00::/7
    if (v6[0] == 0x20 and v6[1] == 0x01 and v6[2] == 0x0d and v6[3] == 0xb8) return false;
    const nat64_wk = [12]u8{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 };
    const nat64_loc = [6]u8{ 0x00, 0x64, 0xff, 0x9b, 0x00, 0x01 };
    if (std.mem.eql(u8, v6[0..12], &nat64_wk) or std.mem.eql(u8, v6[0..6], &nat64_loc)) {
        return false;
    }
    assert(v6[0] != 0xff);
    return true;
}

comptime {
    if (@import("builtin").is_test) _ = @import("book_test.zig");
}
