//! Packet-number ownership of outstanding frames. Retire a frame before applying
//! the ACK or loss so the caller can see which other copies are still in flight.
const std = @import("std");
const assert = std.debug.assert;
const protocol = @import("protocol.zig");
const RangeSet = @import("range_set.zig").RangeSet;
const InFlightFrame = protocol.InFlightFrame;
const max_quic_offset = protocol.max_quic_offset;
const max_in_flight = protocol.max_in_flight;

pub const Flight = struct {
    frames: []InFlightFrame,
    count: u32 = 0,

    const Self = @This();

    pub fn track(self: *Self, entry: InFlightFrame) void {
        assert(self.count < self.frames.len);
        assert(self.frames.len <= max_in_flight);
        self.frames[self.count] = entry;
        self.count += 1;
    }

    /// The caller starts at zero. Inspect the replacement at the same index
    /// on the next call, including when a packet contained multiple frames.
    pub fn take(self: *Self, cursor: *u32, first: u64, last: u64) ?InFlightFrame {
        assert(cursor.* <= self.count);
        assert(self.count <= self.frames.len);
        while (cursor.* < self.count) : (cursor.* += 1) {
            const entry = self.frames[cursor.*];
            if (entry.packet_number < first or entry.packet_number > last) continue;
            self.count -= 1;
            self.frames[cursor.*] = self.frames[self.count];
            return entry;
        }
        assert(cursor.* == self.count);
        return null;
    }

    pub fn count_copies(self: *const Self, entry: InFlightFrame, target_byte: ?u64) u32 {
        assert(self.count <= self.frames.len);
        var count: u32 = 0;
        if (entry.kind == .stream_data) {
            for (self.frames[0..self.count]) |other| {
                if (other.kind != .stream_data or other.stream_id != entry.stream_id) continue;
                if (target_byte) |b| {
                    if (other.offset <= b and other.offset + other.len > b) count += 1;
                } else if (other.fin) {
                    count += 1;
                }
            }
            assert(count <= self.count);
            return count;
        }
        for (self.frames[0..self.count]) |other| {
            if (ctrl_entry_matches(other, entry)) count += 1;
        }
        assert(count <= self.count);
        return count;
    }

    pub fn has_fin(self: *const Self, stream_id: u64) bool {
        assert(self.count <= self.frames.len);
        assert(stream_id <= max_quic_offset);
        for (self.frames[0..self.count]) |other| {
            if (other.kind == .stream_data and other.stream_id == stream_id and other.fin) {
                return true;
            }
        }
        return false;
    }

    pub fn overlaps(
        self: *const Self,
        stream_id: u64,
        start: u64,
        end: u64,
    ) bool {
        assert(start < end);
        assert(self.count <= self.frames.len);
        for (self.frames[0..self.count]) |other| {
            if (other.kind != .stream_data or other.stream_id != stream_id or other.len == 0) {
                continue;
            }
            if (other.offset < end and other.offset + other.len > start) return true;
        }
        return false;
    }

    pub fn subtract(self: *const Self, stream_id: u64, rem: *RangeSet) void {
        assert(self.count <= self.frames.len);
        assert(stream_id <= max_quic_offset);
        for (self.frames[0..self.count]) |other| {
            if (rem.count == 0) break;
            if (other.kind != .stream_data or other.stream_id != stream_id or other.len == 0) {
                continue;
            }
            rem.remove_range(other.offset, other.offset + other.len);
        }
    }

    pub fn has_control(self: *const Self, entry: InFlightFrame) bool {
        assert(entry.kind != .stream_data);
        assert(self.count <= self.frames.len);
        for (self.frames[0..self.count]) |other| {
            if (ctrl_entry_matches(other, entry)) return true;
        }
        return false;
    }
};

fn ctrl_entry_matches(a: InFlightFrame, b: InFlightFrame) bool {
    assert(b.kind != .stream_data);
    assert(b.packet_number <= max_quic_offset);
    if (a.kind != b.kind) return false;
    return switch (b.kind) {
        .reset_stream, .stop_sending => a.stream_id == b.stream_id,
        .max_data,
        .max_streams_bidi,
        .max_streams_uni,
        .data_blocked,
        .streams_blocked_bidi,
        .streams_blocked_uni,
        => a.offset == b.offset,
        .max_stream_data, .stream_data_blocked => a.stream_id == b.stream_id and
            a.offset == b.offset,
        .stream_data => unreachable,
    };
}

test "range retirement visits each matching frame once and keeps outstanding copies visible" {
    var backing: [7]InFlightFrame = undefined;
    var flight = Flight{ .frames = &backing };
    const packets = [_]u64{ 8, 7, 9, 6, 8, 10, 7 };
    for (packets, 0..) |pn, i| {
        flight.track(.{
            .packet_number = pn,
            .stream_id = 4,
            .offset = i * 10,
            .len = 10,
            .kind = .stream_data,
            .fin = false,
        });
    }

    var visited = [_]bool{false} ** packets.len;
    var cursor: u32 = 0;
    while (flight.take(&cursor, 7, 8)) |entry| {
        const index = entry.offset / 10;
        try std.testing.expect(!visited[index]);
        visited[index] = true;
        try std.testing.expect(!flight.overlaps(4, entry.offset, entry.offset + entry.len));
    }
    try std.testing.expectEqual(@as(u32, 3), flight.count);
    for (packets, 0..) |pn, i| {
        try std.testing.expectEqual(pn == 7 or pn == 8, visited[i]);
        try std.testing.expectEqual(!visited[i], flight.overlaps(4, i * 10, i * 10 + 10));
    }
    cursor = 0;
    while (flight.take(&cursor, 0, max_quic_offset)) |entry| {
        const index = entry.offset / 10;
        try std.testing.expect(!visited[index]);
        visited[index] = true;
    }
    try std.testing.expectEqual(@as(u32, 0), flight.count);
    try std.testing.expect(std.mem.allEqual(bool, &visited, true));
}
