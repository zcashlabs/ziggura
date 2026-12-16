//! Zakura P2P v2 Stream 6, Version 3 regulated block-sync state machine.
//!
//! Pure sans-I/O requester and server state machine built on `v2.block_sync` codecs and
//! `ChainSource`. Never trusts or publishes unvalidated block bodies: every inbound `Block`
//! frame is matched against an active `GetBlocks` range (and verified header hash when known)
//! and yielded as a zero-copy `CandidateBlock` for `node.accept`.
//!
//! Provenance: Stream 6 v3 regulated serving/requesting rules (`Status`, `GetBlocks` overlap
//! checks, incremental `Block` streaming under `max_blocks_per_response` / `max_response_bytes`,
//! and `BlocksDone` / `RangeUnavailable` endings) derived from stock Zakura
//! (`zakura-network/src/zakura/block_sync/regulated/{session,serving}.rs`, MIT/Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const block = @import("../../../consensus/root.zig").block;
const codec_chain = @import("../../../common/root.zig").codec;
const rules = @import("../../../chain/root.zig").rules;
const v2 = @import("../../../wire/root.zig").v2;
const hdr_sync = @import("headers.zig");
const src = @import("source.zig");

/// Compile-time bounds for strictly bounded zero-heap block serving and requesting.
pub const max_serve_ranges: usize = 8;
pub const max_req_ranges: usize = 32;
pub const default_max_blocks_per_response: u32 = 16;
pub const default_max_inflight_requests: u32 = 8;
pub const default_max_response_bytes: u32 = 8 * 1024 * 1024;

comptime {
    assert(max_serve_ranges == default_max_inflight_requests);
    assert(default_max_blocks_per_response >= 1);
    assert(default_max_blocks_per_response <= v2.block_sync.max_blocks_per_request);
    assert(default_max_response_bytes <= v2.block_sync.max_response_bytes);
    assert(default_max_response_bytes >= v2.codec.max_block_bytes);
}

/// Explicit error set for Stream 6, Version 3 block-sync state transitions.
pub const Error = v2.CodecError || block.Error || error{
    EndingCountMismatch,
    InflightLimitExceeded,
    MissingPeerStatus,
    MissingSource,
    OverlappingRange,
    RangeExceedsPeerLimit,
    UnexpectedBlockHash,
    UnexpectedEnding,
    UnsolicitedBlock,
};

/// Unvalidated candidate block body yielded for `node.accept(bytes, now_seconds)`.
pub const CandidateBlock = struct {
    height: u32,
    header_hash: [32]u8,
    parent_hash: [32]u8,
    bytes: []const u8,
};

/// Inbound Stream 6 event returned from `on_frame`.
pub const Event = union(enum) {
    status: v2.block_sync.Status,
    get_blocks: v2.block_sync.BlockRange,
    candidate_block: CandidateBlock,
    blocks_done: v2.block_sync.BlockRange,
    range_unavailable: v2.block_sync.BlockRange,
};

const ServeRange = struct {
    start_height: u32,
    requested_count: u32,
    max_blocks: u32,
    sent_count: u32 = 0,
    sent_bytes: u32 = 0,
};

const ReqRange = struct {
    start_height: u32,
    requested_count: u32,
    received_count: u32 = 0,
    sent_on_wire: bool = false,
};

/// External verified-header hash ring used to disambiguate concurrent Stream 6 ranges
/// when `HeaderSyncState` runs with `external_tracking = true`.
pub const ExpectedHashes = struct {
    hashes: []const [32]u8,
    mask: u32,
    min_height: u32,
    max_height: u32,

    pub fn lookup(self: ExpectedHashes, height: u32) ?[32]u8 {
        assert(self.hashes.len > 0);
        assert(@as(usize, self.mask) + 1 == self.hashes.len);
        if (height < self.min_height or height > self.max_height) return null;
        return self.hashes[height & self.mask];
    }
};

/// Bounded Stream 6, Version 3 regulated block-sync state machine.
pub const BlockSyncState = struct {
    network: rules.Network,
    outbound_frame_cap: u32,
    max_blocks_per_response: u32 = default_max_blocks_per_response,
    max_inflight_requests: u32 = default_max_inflight_requests,
    max_response_bytes: u32 = default_max_response_bytes,
    status_dirty: bool = true,
    peer_status: ?v2.block_sync.Status = null,
    expected_hashes: ?ExpectedHashes = null,
    serve_ranges: [max_serve_ranges]ServeRange = undefined,
    serve_len: usize = 0,
    req_ranges: [max_req_ranges]ReqRange = undefined,
    req_len: usize = 0,

    pub fn init(network: rules.Network, outbound_frame_cap: u32) BlockSyncState {
        assert(v2.frame_cap_carries_payload(outbound_frame_cap));
        assert(outbound_frame_cap >= v2.frame_header_bytes + v2.block_sync.status_payload_bytes);
        return .{
            .network = network,
            .outbound_frame_cap = outbound_frame_cap,
        };
    }

    /// Marks local `Status` dirty so the next `poll_outbound` advertises the new tip.
    pub fn mark_status_dirty(self: *BlockSyncState) void {
        assert(self.serve_len <= max_serve_ranges);
        assert(self.req_len <= max_req_ranges);
        self.status_dirty = true;
    }

    /// Returns whether any outbound `GetBlocks` range is currently in flight.
    pub fn has_inflight_requests(self: *const BlockSyncState) bool {
        assert(self.req_len <= max_req_ranges);
        assert(self.serve_len <= max_serve_ranges);
        return self.req_len > 0;
    }

    /// Returns whether `height` is already covered by any live outbound `GetBlocks` range.
    pub fn is_height_requested(self: *const BlockSyncState, height: u32) bool {
        assert(self.req_len <= max_req_ranges);
        for (self.req_ranges[0..self.req_len]) |r| {
            const last = r.start_height + r.requested_count - 1;
            if (height >= r.start_height and height <= last) {
                assert(r.requested_count >= 1);
                return true;
            }
        }
        return false;
    }

    /// Queues an outbound `GetBlocks` range subject to peer limits and non-overlap.
    pub fn request_range(self: *BlockSyncState, start_height: u32, count: u32) Error!void {
        const peer = self.peer_status orelse return error.MissingPeerStatus;
        if (count == 0 or count > peer.max_blocks_per_response) {
            return error.RangeExceedsPeerLimit;
        }
        const last = std.math.add(u32, start_height, count - 1) catch {
            return error.HeightOutOfRange;
        };
        if (start_height < peer.servable_low or last > peer.servable_high) {
            return error.RangeExceedsPeerLimit;
        }
        const max_live = @min(max_req_ranges, @as(usize, peer.max_inflight_requests));
        if (self.req_len >= max_live) return error.InflightLimitExceeded;
        for (self.req_ranges[0..self.req_len]) |existing| {
            if (ranges_overlap(
                start_height,
                last,
                existing.start_height,
                existing.start_height + existing.requested_count - 1,
            )) {
                return error.OverlappingRange;
            }
        }
        self.req_ranges[self.req_len] = .{
            .start_height = start_height,
            .requested_count = count,
            .received_count = 0,
            .sent_on_wire = false,
        };
        self.req_len += 1;
        assert(self.req_len <= max_req_ranges);
        assert(last <= v2.codec.height_max);
    }

    /// Decodes and validates one inbound Stream 6 frame.
    pub fn on_frame(
        self: *BlockSyncState,
        frame_bytes: []const u8,
        header_state: ?*const hdr_sync.HeaderSyncState,
        inbound_frame_cap: u32,
    ) Error!Event {
        const decoded = try v2.block_sync.decode_frame(frame_bytes, inbound_frame_cap);
        assert(decoded.consumed == frame_bytes.len);
        return switch (decoded.message) {
            .status => |st| {
                self.peer_status = st;
                return .{ .status = st };
            },
            .get_blocks => |range| {
                try self.admit_serve_range(range);
                return .{ .get_blocks = range };
            },
            .block => |raw_block| .{
                .candidate_block = try self.handle_inbound_block(raw_block, header_state),
            },
            .blocks_done => |ending| {
                try self.handle_blocks_done(ending);
                return .{ .blocks_done = ending };
            },
            .range_unavailable => |ending| {
                try self.handle_range_unavailable(ending);
                return .{ .range_unavailable = ending };
            },
        };
    }

    /// Encodes the next pending Stream 6 frame (`Status`, `GetBlocks`, `Block`, or ending).
    pub fn poll_outbound(
        self: *BlockSyncState,
        source: ?src.ChainSource,
        out_buf: []u8,
    ) Error!?[]const u8 {
        assert(self.serve_len <= max_serve_ranges);
        assert(self.req_len <= max_req_ranges);
        if (self.status_dirty) {
            if (source) |s| {
                const msg = v2.block_sync.Message{ .status = self.build_status(s) };
                const encoded = try v2.block_sync.encode_frame(
                    out_buf,
                    &msg,
                    self.outbound_frame_cap,
                );
                self.status_dirty = false;
                return encoded;
            }
        }
        for (self.req_ranges[0..self.req_len]) |*req| {
            if (!req.sent_on_wire) {
                const msg = v2.block_sync.Message{
                    .get_blocks = .{
                        .start_height = req.start_height,
                        .count = req.requested_count,
                    },
                };
                const encoded = try v2.block_sync.encode_frame(
                    out_buf,
                    &msg,
                    self.outbound_frame_cap,
                );
                req.sent_on_wire = true;
                return encoded;
            }
        }
        if (self.serve_len > 0) {
            const s = source orelse return error.MissingSource;
            return try self.emit_serve_step(s, out_buf);
        }
        return null;
    }

    fn build_status(self: *const BlockSyncState, source: src.ChainSource) v2.block_sync.Status {
        const t = source.tip();
        const st = v2.block_sync.Status{
            .servable_low = t.low_height,
            .servable_high = t.high_height,
            .tip_hash = t.tip_hash,
            .max_blocks_per_response = self.max_blocks_per_response,
            .max_inflight_requests = self.max_inflight_requests,
            .max_response_bytes = self.max_response_bytes,
        };
        assert(st.servable_low <= st.servable_high);
        assert(st.max_blocks_per_response <= v2.block_sync.max_blocks_per_request);
        return st;
    }

    fn admit_serve_range(self: *BlockSyncState, range: v2.block_sync.BlockRange) Error!void {
        if (self.serve_len >= max_serve_ranges) return error.InflightLimitExceeded;
        const last = range.start_height + range.count - 1;
        for (self.serve_ranges[0..self.serve_len]) |existing| {
            if (ranges_overlap(
                range.start_height,
                last,
                existing.start_height,
                existing.start_height + existing.requested_count - 1,
            )) {
                return error.OverlappingRange;
            }
        }
        self.serve_ranges[self.serve_len] = .{
            .start_height = range.start_height,
            .requested_count = range.count,
            .max_blocks = @min(range.count, self.max_blocks_per_response),
            .sent_count = 0,
            .sent_bytes = 0,
        };
        self.serve_len += 1;
        assert(self.serve_len <= max_serve_ranges);
        assert(last <= v2.codec.height_max);
    }

    fn emit_serve_step(
        self: *BlockSyncState,
        source: src.ChainSource,
        out_buf: []u8,
    ) Error![]const u8 {
        assert(self.serve_len > 0);
        var active = &self.serve_ranges[0];
        if (active.sent_count < active.max_blocks) {
            const next_height = active.start_height + active.sent_count;
            if (source.block_at(next_height)) |blk| {
                const body_len: u32 = @intCast(blk.len);
                const room_bytes = self.max_response_bytes -| active.sent_bytes;
                const frame_len: u32 = v2.frame_header_bytes + 1 + body_len;
                if (body_len <= room_bytes and frame_len <= self.outbound_frame_cap) {
                    const msg = v2.block_sync.Message{ .block = blk };
                    const encoded = try v2.block_sync.encode_frame(
                        out_buf,
                        &msg,
                        self.outbound_frame_cap,
                    );
                    active.sent_count += 1;
                    active.sent_bytes += body_len;
                    assert(active.sent_count <= active.max_blocks);
                    return encoded;
                }
            }
        }
        const finished = active.*;
        self.remove_serve_at(0);
        const end_msg: v2.block_sync.Message = if (finished.sent_count == 0)
            .{ .range_unavailable = .{
                .start_height = finished.start_height,
                .count = finished.requested_count,
            } }
        else
            .{ .blocks_done = .{
                .start_height = finished.start_height,
                .count = finished.sent_count,
            } };
        const encoded = try v2.block_sync.encode_frame(
            out_buf,
            &end_msg,
            self.outbound_frame_cap,
        );
        assert(self.serve_len < max_serve_ranges);
        return encoded;
    }

    fn handle_inbound_block(
        self: *BlockSyncState,
        raw_block: []const u8,
        header_state: ?*const hdr_sync.HeaderSyncState,
    ) Error!CandidateBlock {
        if (self.req_len == 0) return error.UnsolicitedBlock;
        var reader = try codec_chain.Reader.init(raw_block);
        const parsed_hdr = try block.Header.read(&reader, self.network);

        const match_idx = try self.match_block_range(&parsed_hdr, header_state);
        var req = &self.req_ranges[match_idx];
        const height = req.start_height + req.received_count;
        req.received_count += 1;
        assert(req.received_count <= req.requested_count);
        assert(raw_block.len >= parsed_hdr.raw.len);
        return CandidateBlock{
            .height = height,
            .header_hash = parsed_hdr.hash,
            .parent_hash = parsed_hdr.parent,
            .bytes = raw_block,
        };
    }

    fn match_block_range(
        self: *const BlockSyncState,
        parsed_hdr: *const block.Header,
        header_state: ?*const hdr_sync.HeaderSyncState,
    ) Error!usize {
        var any_open: ?usize = null;
        var saw_tracked_mismatch = false;
        for (self.req_ranges[0..self.req_len], 0..) |req, idx| {
            if (!req.sent_on_wire or req.received_count >= req.requested_count) continue;
            const expected_height = req.start_height + req.received_count;
            if (self.lookup_expected_hash(expected_height, header_state)) |expected| {
                if (std.mem.eql(u8, &expected, &parsed_hdr.hash)) {
                    assert(idx < self.req_len);
                    return idx;
                }
                saw_tracked_mismatch = true;
                continue;
            }
            if (any_open == null) any_open = idx;
        }
        if (any_open) |idx| {
            assert(idx < self.req_len);
            return idx;
        }
        if (saw_tracked_mismatch) return error.UnexpectedBlockHash;
        return error.UnsolicitedBlock;
    }

    fn lookup_expected_hash(
        self: *const BlockSyncState,
        height: u32,
        header_state: ?*const hdr_sync.HeaderSyncState,
    ) ?[32]u8 {
        assert(self.req_len <= max_req_ranges);
        assert(self.serve_len <= max_serve_ranges);
        if (self.expected_hashes) |ring| {
            if (ring.lookup(height)) |h| return h;
        }
        if (header_state) |hs| {
            if (hs.tracked_header(height)) |tracked| return tracked.hash;
        }
        return null;
    }

    fn handle_blocks_done(self: *BlockSyncState, ending: v2.block_sync.BlockRange) Error!void {
        const idx = self.find_sent_req(ending.start_height) orelse return error.UnexpectedEnding;
        const req = self.req_ranges[idx];
        if (ending.count == 0 or ending.count > req.requested_count or
            ending.count != req.received_count)
        {
            return error.EndingCountMismatch;
        }
        self.remove_req_at(idx);
        assert(self.req_len < max_req_ranges);
        assert(ending.count == req.received_count);
    }

    fn handle_range_unavailable(
        self: *BlockSyncState,
        ending: v2.block_sync.BlockRange,
    ) Error!void {
        const idx = self.find_sent_req(ending.start_height) orelse return error.UnexpectedEnding;
        const req = self.req_ranges[idx];
        if (ending.count != req.requested_count or req.received_count != 0) {
            return error.EndingCountMismatch;
        }
        self.remove_req_at(idx);
        assert(self.req_len < max_req_ranges);
        assert(req.received_count == 0);
    }

    fn find_sent_req(self: *const BlockSyncState, start_height: u32) ?usize {
        assert(self.req_len <= max_req_ranges);
        for (self.req_ranges[0..self.req_len], 0..) |req, idx| {
            if (req.sent_on_wire and req.start_height == start_height) {
                assert(idx < self.req_len);
                return idx;
            }
        }
        return null;
    }

    fn remove_serve_at(self: *BlockSyncState, idx: usize) void {
        assert(idx < self.serve_len);
        const tail = self.serve_len - 1;
        if (idx < tail) {
            std.mem.copyForwards(
                ServeRange,
                self.serve_ranges[idx..tail],
                self.serve_ranges[idx + 1 .. self.serve_len],
            );
        }
        self.serve_len = tail;
        assert(self.serve_len < max_serve_ranges);
    }

    fn remove_req_at(self: *BlockSyncState, idx: usize) void {
        assert(idx < self.req_len);
        const tail = self.req_len - 1;
        if (idx < tail) {
            std.mem.copyForwards(
                ReqRange,
                self.req_ranges[idx..tail],
                self.req_ranges[idx + 1 .. self.req_len],
            );
        }
        self.req_len = tail;
        assert(self.req_len < max_req_ranges);
    }
};

fn ranges_overlap(a_start: u32, a_last: u32, b_start: u32, b_last: u32) bool {
    assert(a_start <= a_last);
    assert(b_start <= b_last);
    return a_start <= b_last and b_start <= a_last;
}

const testing = std.testing;
const catalog = @import("../../../storage/root.zig").catalog;
const reg1_blk = @embedFile("../../../testdata/regtest/regtest-1.bin");

test "block sync serves RangeUnavailable and rejects hash mismatch vs verified header" {
    var entries: [2]catalog.Entry = undefined;
    var bodies: [4096]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    const adapter = src.CatalogSource.init(&cat, 1);

    var srv = BlockSyncState.init(.regtest, 65536);
    srv.status_dirty = false;
    var fbuf: [4096]u8 = undefined;
    const req = v2.block_sync.Message{ .get_blocks = .{ .start_height = 5, .count = 2 } };
    const req_f = try v2.block_sync.encode_frame(&fbuf, &req, 65536);
    _ = try srv.on_frame(req_f, null, 65536);
    const resp_f = (try srv.poll_outbound(adapter.as_source(), &fbuf)).?;
    const dec = try v2.block_sync.decode_frame(resp_f, 65536);
    try testing.expectEqual(@as(u32, 5), dec.message.range_unavailable.start_height);
    try testing.expectEqual(@as(u32, 2), dec.message.range_unavailable.count);

    // Client with verified Stream 5 header at height 1 rejects a Block with wrong hash.
    var cli = BlockSyncState.init(.regtest, 65536);
    cli.status_dirty = false;
    cli.peer_status = .{
        .servable_low = 0,
        .servable_high = 2,
        .tip_hash = [_]u8{0xaa} ** 32,
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 65536,
    };
    try cli.request_range(1, 1);
    _ = try cli.poll_outbound(null, &fbuf);

    var hs = hdr_sync.HeaderSyncState.init(.regtest, v2.header_sync.frame_cap, 65536);
    hs.tracked[0] = .{
        .height = 1,
        .hash = [_]u8{0xee} ** 32,
        .parent = cat.tip(),
        .body_size = @intCast(reg1_blk.len),
    };
    hs.tracked_len = 1;

    const blk_f = try v2.block_sync.encode_frame(&fbuf, &.{ .block = reg1_blk }, 65536);
    try testing.expectError(error.UnexpectedBlockHash, cli.on_frame(blk_f, &hs, 65536));

    // Ending count mismatch (BlocksDone claiming 1 when 0 received) fails closed.
    const bad_done = v2.block_sync.Message{ .blocks_done = .{ .start_height = 1, .count = 1 } };
    const done_f = try v2.block_sync.encode_frame(&fbuf, &bad_done, 65536);
    try testing.expectError(error.EndingCountMismatch, cli.on_frame(done_f, &hs, 65536));
}
