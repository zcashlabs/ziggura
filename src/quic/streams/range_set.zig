//! Byte coverage for acknowledgement and retransmission in a fixed range table.
const std = @import("std");
const assert = std.debug.assert;
const reassembly = @import("../reassembly.zig");
const ByteRange = @import("protocol.zig").ByteRange;

/// Fixed-capacity sorted, disjoint, coalesced set of half-open `[start, end)` byte ranges.
pub const RangeSet = struct {
    items: []ByteRange,
    count: u32 = 0,

    pub fn init(items: []ByteRange) RangeSet {
        assert(items.len >= 2);
        assert(items.len <= reassembly.max_ranges);
        return .{ .items = items, .count = 0 };
    }

    pub fn clear(self: *RangeSet) void {
        assert(self.count <= self.items.len);
        self.count = 0;
        assert(self.count == 0);
    }

    pub fn pop_head(self: *RangeSet) void {
        assert(self.count > 0);
        const rem = self.count - 1;
        if (rem > 0) {
            std.mem.copyForwards(ByteRange, self.items[0..rem], self.items[1..self.count]);
        }
        self.count = rem;
        assert(self.count <= self.items.len);
    }

    /// Inserts `[start, end)` merging overlapping/adjacent ranges. Returns `false` only if full
    /// and the new interval does not touch any existing range.
    pub fn insert_merge(self: *RangeSet, start: u64, end: u64) bool {
        assert(start < end);
        assert(self.count <= self.items.len);

        var first: u32 = 0;
        while (first < self.count and self.items[first].end < start) : (first += 1) {}
        var after: u32 = first;
        while (after < self.count and self.items[after].start <= end) : (after += 1) {}

        const merged = after - first;
        if (merged == 0 and self.count == self.items.len) return false;

        const lo = if (merged > 0) @min(start, self.items[first].start) else start;
        const hi = if (merged > 0) @max(end, self.items[after - 1].end) else end;
        const tail = self.count - after;

        if (merged == 0) {
            const dst = self.items[first + 1 .. first + 1 + tail];
            const src = self.items[first .. first + tail];
            std.mem.copyBackwards(ByteRange, dst, src);
            self.count += 1;
        } else if (merged > 1) {
            const dst = self.items[first + 1 .. first + 1 + tail];
            const src = self.items[after .. after + tail];
            std.mem.copyForwards(ByteRange, dst, src);
            self.count -= merged - 1;
        }
        self.items[first] = .{ .start = lo, .end = hi };
        self.assert_invariants();
        return true;
    }

    /// Merges the two adjacent ranges separated by the smallest gap, freeing 1 slot.
    fn merge_smallest_gap(self: *RangeSet) void {
        assert(self.count >= 2);
        var best: u32 = 0;
        var best_gap: u64 = self.items[1].start - self.items[0].end;
        var i: u32 = 1;
        while (i + 1 < self.count) : (i += 1) {
            const gap = self.items[i + 1].start - self.items[i].end;
            if (gap < best_gap) {
                best_gap = gap;
                best = i;
            }
        }
        self.items[best].end = self.items[best + 1].end;
        const tail = self.count - (best + 2);
        if (tail > 0) {
            const dst = self.items[best + 1 .. best + 1 + tail];
            const src = self.items[best + 2 .. best + 2 + tail];
            std.mem.copyForwards(ByteRange, dst, src);
        }
        self.count -= 1;
        assert(self.count >= 1);
        self.assert_invariants();
    }

    /// Losslessly inserts `[start, end)`, coalescing the smallest gap first if full.
    pub fn insert_or_coalesce(self: *RangeSet, start: u64, end: u64) void {
        assert(start < end);
        assert(self.items.len >= 2);
        if (self.insert_merge(start, end)) return;
        self.merge_smallest_gap();
        const ok = self.insert_merge(start, end);
        assert(ok);
    }

    /// Removes `[start, end)` from the set. If splitting an interior range would exceed capacity,
    /// leaves that range intact (safe for retransmit sets where duplicate sends are idempotent).
    pub fn remove_range(self: *RangeSet, start: u64, end: u64) void {
        assert(start <= end);
        assert(self.count <= self.items.len);
        if (start == end or self.count == 0) return;

        var i: u32 = 0;
        while (i < self.count) {
            const cur = self.items[i];
            if (cur.end <= start) {
                i += 1;
                continue;
            }
            if (cur.start >= end) break;
            if (start <= cur.start and end >= cur.end) {
                const tail = self.count - (i + 1);
                if (tail > 0) {
                    std.mem.copyForwards(
                        ByteRange,
                        self.items[i .. i + tail],
                        self.items[i + 1 .. i + 1 + tail],
                    );
                }
                self.count -= 1;
            } else if (start <= cur.start) {
                self.items[i].start = end;
                i += 1;
            } else if (end >= cur.end) {
                self.items[i].end = start;
                i += 1;
            } else {
                if (self.count == self.items.len) return;
                const tail = self.count - (i + 1);
                std.mem.copyBackwards(
                    ByteRange,
                    self.items[i + 2 .. i + 2 + tail],
                    self.items[i + 1 .. i + 1 + tail],
                );
                self.items[i].end = start;
                self.items[i + 1] = .{ .start = end, .end = cur.end };
                self.count += 1;
                break;
            }
        }
        self.assert_invariants();
    }

    /// Inserts every sub-interval of `[start, end)` not covered by `exclude`.
    pub fn insert_subtracting(
        self: *RangeSet,
        start: u64,
        end: u64,
        exclude: *const RangeSet,
    ) void {
        assert(start < end);
        assert(exclude.count <= exclude.items.len);
        var cur = start;
        var i: u32 = 0;
        while (i < exclude.count and cur < end) : (i += 1) {
            const ex = exclude.items[i];
            if (ex.end <= cur) continue;
            if (ex.start >= end) break;
            if (ex.start > cur) self.insert_or_coalesce(cur, ex.start);
            cur = @max(cur, ex.end);
        }
        if (cur < end) self.insert_or_coalesce(cur, end);
    }

    /// Pops up to `max_len` bytes from the lowest-offset range in the set.
    pub fn pop_front(self: *RangeSet, max_len: u32) ?ByteRange {
        assert(max_len > 0);
        if (self.count == 0) return null;
        const head = self.items[0];
        const take: u64 = @min(head.end - head.start, @as(u64, max_len));
        const out: ByteRange = .{ .start = head.start, .end = head.start + take };
        if (out.end == head.end) {
            self.pop_head();
        } else {
            self.items[0].start = out.end;
        }
        assert(out.start < out.end);
        return out;
    }

    /// Returns the lowest offset in `[start, end)` not covered by `self`, or `null` if all covered.
    pub fn first_uncovered(self: *const RangeSet, start: u64, end: u64) ?u64 {
        assert(start < end);
        assert(self.count <= self.items.len);
        var cur = start;
        var i: u32 = 0;
        while (i < self.count and cur < end) : (i += 1) {
            const r = self.items[i];
            if (r.end <= cur) continue;
            if (r.start > cur) return cur;
            cur = @max(cur, r.end);
        }
        return if (cur < end) cur else null;
    }

    pub fn assert_invariants(self: *const RangeSet) void {
        assert(self.count <= self.items.len);
        var i: u32 = 0;
        while (i < self.count) : (i += 1) {
            assert(self.items[i].start < self.items[i].end);
            if (i > 0) assert(self.items[i - 1].end < self.items[i].start);
        }
    }
};
