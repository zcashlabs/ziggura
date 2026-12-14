//! Single address reservation for the journal and bounded working memory.
//! A read-only mapping spans virtual addresses only. The file is never padded
//! to this length. A catalog entry becomes readable after the writer has
//! checked every recovered record or acknowledged a complete new commit.
//! Keep the exclusive file lock until both mappings are gone. As with other
//! file-backed databases, an external truncate violates that contract.
const std = @import("std");
const p = std.posix;
const assert = std.debug.assert;
const node = @import("host.zig");
const c = @import("../common/root.zig").codec;
const journal = @import("../storage/root.zig").journal;
const page_size_min = std.heap.page_size_min;
const Memory = node.Production.Memory;
const Reservation = @import("../state/root.zig").index.Reservation;
const start = std.mem.alignForward(usize, @sizeOf(Memory), Reservation.alignment);
const stride = Reservation.size(node.production.index);
const arena_bytes = start + 3 * stride;
const reserve_flags: p.MAP = blk: {
    var flags: p.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(p.MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

pub const address_limit: u64 = 512 * 1024 * 1024 * 1024;

comptime {
    assert(reserve_flags.TYPE == .PRIVATE and reserve_flags.ANONYMOUS);
    assert(@bitSizeOf(usize) >= 64);
    assert(@alignOf(Memory) <= page_size_min);
    assert(address_limit % page_size_min == 0);
    assert(node.production.reserved);
    assert(Reservation.alignment <= page_size_min);
    assert(@sizeOf(Memory) <= start and arena_bytes > start);
    assert(node.production.bytes >= journal.replacement_max * c.max_block);
}

pub const Storage = struct {
    memory: *Memory,
    arena: []align(page_size_min) u8,
    mapping: []align(page_size_min) const u8,

    pub fn open(file: std.fs.File) !Storage {
        const arena = try p.mmap(
            null,
            arena_bytes,
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        errdefer p.munmap(arena);
        const mapping = try p.mmap(
            null,
            address_limit,
            p.PROT.READ,
            .{ .TYPE = .SHARED },
            file.handle,
            0,
        );
        assert(mapping.len == address_limit);
        assert(arena.len == arena_bytes);
        const memory: *Memory = @ptrCast(arena.ptr);
        const banks = &memory.banks;
        for (banks, 0..) |*bank, i| {
            const offset = start + stride * i;
            bank.index = Reservation.bind(
                node.production.index,
                @alignCast(arena[offset..][0..stride]),
            );
        }
        memory.compaction = Reservation.bind(
            node.production.index,
            @alignCast(arena[start + stride * banks.len ..]),
        );
        return .{ .memory = memory, .arena = arena, .mapping = mapping };
    }

    pub fn close(self: *const Storage) void {
        assert(self.arena.len == arena_bytes);
        assert(self.mapping.len == address_limit);
        p.munmap(self.mapping);
        p.munmap(self.arena);
    }
};
