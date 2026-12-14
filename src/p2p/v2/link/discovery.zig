//! Discovery shares the control handshake and stream multiplexer with the sync services.
//! The caller owns a book for the listening node and one session per connection.
//! An authenticated announcement can enter the book. It never authorizes a dial.
const std = @import("std");
const assert = std.debug.assert;
const v2 = @import("../../../wire/root.zig").v2;
const exchange = @import("../exchange/root.zig");
const mux = @import("../../../quic/root.zig").streams;
const disc = @import("../../discovery/session.zig");
const wire = @import("../../../wire/root.zig").discovery.wire;
const catalog = @import("../../../storage/root.zig").catalog;

pub const capability = wire.capability;
pub const Session = disc.Session;
pub const Book = disc.Book;
pub const Stats = disc.Stats;

pub const Attachment = struct {
    directory: ?*Book = null,
    scratch: ?*Session = null,
    active: bool = false,

    pub fn enable(self: *Attachment, ex: *exchange.Exchange, book: *Book, storage: *Session) void {
        assert(self.directory == null and self.scratch == null);
        assert(!self.active);
        const ctrl = &ex.ctrl;
        assert(std.mem.eql(u8, &book.config.local_node_id, &ctrl.config.local_node_id));
        self.directory = book;
        self.scratch = storage;
        ctrl.config.handshake.supported_capabilities |= capability;
        ctrl.offered_capabilities |= capability;
    }

    pub fn activate(
        self: *Attachment,
        ex: *const exchange.Exchange,
        role: mux.Role,
        now_ms: u64,
        now_seconds: u64,
    ) !void {
        assert(ex.is_established());
        if (self.active or self.scratch == null) return;
        const neg = ex.negotiated() orelse return;
        if (neg.accepted_capabilities & capability == 0) return;
        const remote = ex.ctrl.config.remote_node_id;
        const storage = self.scratch.?;
        try storage.init(self.directory.?, remote, role, now_ms, now_seconds);
        self.active = true;
        assert(self.session() == storage);
    }

    pub fn session(self: *const Attachment) ?*Session {
        assert(!self.active or self.directory != null);
        assert(!self.active or self.scratch != null);
        return if (self.active) self.scratch else null;
    }

    pub fn accept(
        self: *Attachment,
        stream: u64,
        prefix: []const u8,
        fin: bool,
        now_ms: u64,
    ) !bool {
        const s = self.session() orelse return false;
        if (prefix.len != v2.codec.stream_prelude_min_bytes) return false;
        const pre = v2.decode_stream_prelude(prefix) catch return false;
        if (pre.stream_kind != wire.stream_kind) return false;
        if (fin) return error.ClosedDiscovery;
        _ = try wire.decode_stream_prelude(prefix);
        try s.accept(stream, now_ms);
        try s.set_outbound_frame_cap(pre.max_frame_bytes);
        assert(s.owns_stream(stream));
        assert(pre.request_id == null);
        return true;
    }

    pub fn close(self: *Attachment) void {
        assert((self.directory == null) == (self.scratch == null));
        if (self.session()) |s| s.close_local();
        self.active = false;
        assert(self.session() == null);
    }
};

// Describe the same catalog and per-link credit that actually serve these queries.
// The block ledger does not maintain a separate finalized-height checkpoint.
pub fn summaries(ex: *const exchange.Exchange, cat: *const catalog.Catalog) disc.LocalSummaries {
    assert(ex.is_established());
    var result = disc.LocalSummaries{};
    if (ex.headers) |*h| {
        result.header_sync = .{
            .best_height = cat.height,
            .best_hash = cat.tip(),
            .finalized_height = null,
            .serving_headers = true,
            .inbound_slots_free = @intFromBool(h.pub_sub == null),
            .inbound_slots_max = 1,
            .outbound_slots_free = @intFromBool(h.sub == null),
            .outbound_slots_max = 1,
        };
    }
    if (ex.blocks) |*b| {
        assert(b.serve_len <= b.serve_ranges.len);
        const occupied: u32 = @intCast(b.serve_len);
        result.block_sync = .{
            .servable_low = 0,
            .servable_high = cat.height,
            .tip_hash = cat.tip(),
            .free_slots = @intCast(b.max_inflight_requests -| occupied),
            .max_blocks_per_response = b.max_blocks_per_response,
            .max_response_bytes = b.max_response_bytes,
        };
    }
    assert(result.discovery.max_records_per_response > 0);
    return result;
}
