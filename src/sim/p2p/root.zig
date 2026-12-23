//! Unified TigerStyle DST property-testing suite for the Zakura v2 P2P specification
//! suite (`docs/specs/p2p/00`–`09` and `docs/design/p2p/property-testing*.md`).
//!
//! Composes four domain models under a single deterministic `run` / `Report` / `Failure`
//! driver wired into `ziggura-lab proptest <seed> <cases> p2p` (and `all`):
//!   - `transport` (Specs 00, 01, 02): registries, PQ identity/TLS, QUIC transport, control
//!     handshake, 8-byte framing & preludes, link mux & regulation.
//!   - `discovery` (Spec 03): dual-signed node records, wire framing, bounded peer book,
//!     confirmation & disclosure windows, two-peer session DST, local sequence & PeerBook.
//!   - `sync` (Specs 04, 05): Header Sync v9 & Block Sync v3 wire bounds, fork locators,
//!     subscriptions & credit, reservations & terminals, and multi-peer IBD v2 scheduler.
//!   - `relay` (Specs 06, 07, 08, 09): Tx Relay v1 dual-stream DST, BPv1 wire/commitments,
//!     channels/wants/mesh/fallback, and implemented Spec 09 dual-stack integration.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;

pub const transport = @import("transport.zig");
pub const discovery = @import("discovery.zig");
pub const sync = @import("sync.zig");
pub const relay = @import("relay.zig");

pub const max_cases: u32 = 65_536;
pub const domain_count: u64 = 4;

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const Suite = enum(u8) {
    transport = 0,
    discovery = 1,
    sync = 2,
    relay = 3,
};

pub const FailureClass = enum(u8) {
    none = 0,
    transport_failed,
    discovery_failed,
    sync_failed,
    relay_failed,
};

pub const Fault = union(enum) {
    none,
    transport: transport.Fault,
    discovery: discovery.Fault,
    sync: sync.Fault,
    relay: relay.Fault,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible counterexample populated when `run` returns `error.PropertyFailed`.
/// Replaying `run(allocator, failure.seed, 1, &f)` reproduces the exact domain, sub-suite,
/// and failure class.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    suite: Suite = .transport,
    class: FailureClass = .none,
    case_index: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert((self.class == .none) == (self.detail_len == 0));
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, sub_suite: []const u8, sub_detail: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s}.{s}: {s}",
            .{ @tagName(self.suite), sub_suite, sub_detail },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

comptime {
    assert(std.meta.fields(Suite).len == domain_count);
    assert(transport.max_cases == max_cases);
    assert(discovery.max_cases == max_cases);
    assert(sync.max_cases == max_cases);
    assert(relay.max_cases == max_cases);
}

/// Maps a case seed deterministically to one of the four P2P specification domains.
pub fn suite_for_seed(case_seed: u64) Suite {
    const idx = case_seed % domain_count;
    assert(idx < domain_count);
    const out: Suite = @enumFromInt(idx);
    assert(@intFromEnum(out) == idx);
    return out;
}

/// Derives the inner domain seed so consecutive outer seeds visit all 6 sub-suites of every
/// domain uniformly (avoiding `gcd(4, 6) = 2` parity aliasing).
pub fn inner_seed(case_seed: u64) u64 {
    const out = case_seed >> 2;
    assert(out <= case_seed);
    assert((out << 2) <= case_seed);
    return out;
}

pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    var hasher = c.hash_init("ZakuraP2PSpec001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const domain = suite_for_seed(case_seed);
        const sub = try run_one(allocator, domain, case_seed, i, failure, fault);
        total_steps += sub.steps;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&sub.digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var digest_out: [32]u8 = undefined;
    hasher.final(&digest_out);
    return .{
        .seed = seed,
        .cases = cases,
        .steps = total_steps,
        .digest = digest_out,
    };
}

const OneOutcome = struct {
    steps: u64,
    digest: [32]u8,
};

fn run_one(
    allocator: std.mem.Allocator,
    domain: Suite,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
    fault: Fault,
) Error!OneOutcome {
    assert(case_index < max_cases);
    const sub_seed = inner_seed(case_seed);
    assert(suite_for_seed(case_seed) == domain);
    return switch (domain) {
        .transport => run_domain(
            transport,
            .transport,
            .transport_failed,
            allocator,
            case_seed,
            sub_seed,
            case_index,
            failure,
            switch (fault) {
                .transport => |f| f,
                else => .none,
            },
        ),
        .discovery => run_domain(
            discovery,
            .discovery,
            .discovery_failed,
            allocator,
            case_seed,
            sub_seed,
            case_index,
            failure,
            switch (fault) {
                .discovery => |f| f,
                else => .none,
            },
        ),
        .sync => run_domain(
            sync,
            .sync,
            .sync_failed,
            allocator,
            case_seed,
            sub_seed,
            case_index,
            failure,
            switch (fault) {
                .sync => |f| f,
                else => .none,
            },
        ),
        .relay => run_domain(
            relay,
            .relay,
            .relay_failed,
            allocator,
            case_seed,
            sub_seed,
            case_index,
            failure,
            switch (fault) {
                .relay => |f| f,
                else => .none,
            },
        ),
    };
}

fn run_domain(
    comptime mod: type,
    comptime suite: Suite,
    comptime fail_class: FailureClass,
    allocator: std.mem.Allocator,
    case_seed: u64,
    sub_seed: u64,
    case_index: u32,
    failure: *Failure,
    sub_fault: mod.Fault,
) Error!OneOutcome {
    assert(case_index < max_cases);
    var sub_fail: mod.Failure = .{};
    const report = mod.run_with_fault(allocator, sub_seed, 1, &sub_fail, sub_fault) catch |err| {
        if (err == error.PropertyFailed) {
            record_failure(
                failure,
                case_seed,
                case_index,
                suite,
                fail_class,
                sub_fail.steps,
                @tagName(sub_fail.suite),
                sub_fail.text(),
            );
        }
        return err;
    };
    assert(report.cases == 1);
    return .{ .steps = report.steps, .digest = report.digest };
}

fn record_failure(
    failure: *Failure,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    class: FailureClass,
    steps: u32,
    sub_suite: []const u8,
    sub_detail: []const u8,
) void {
    assert(class != .none);
    assert(case_index < max_cases);
    failure.* = .{
        .seed = case_seed,
        .steps = steps,
        .suite = suite,
        .class = class,
        .case_index = case_index,
    };
    failure.set_detail(sub_suite, sub_detail);
}

test {
    _ = transport;
    _ = discovery;
    _ = sync;
    _ = relay;
    _ = @import("root_test.zig");
}
