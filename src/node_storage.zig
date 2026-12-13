//! Single address reservation for the journal and bounded working memory.
//! A read-only mapping spans virtual addresses only. The file is never padded
//! to this length. A catalog entry becomes readable after the writer has
//! checked every recovered record or acknowledged a complete new commit.
//! Keep the exclusive file lock until both mappings are gone. As with other
//! file-backed databases, an external truncate violates that contract.
const std = @import("std");
const p = std.posix;
const assert = std.debug.assert;
const node = @import("node.zig");
const c = @import("codec.zig");
const journal = @import("journal.zig");
const page_size_min = std.heap.page_size_min;
const Memory = node.Production.Memory;

pub const address_limit: u64 = 512 * 1024 * 1024 * 1024;

comptime {
    assert(@bitSizeOf(usize) >= 64);
    assert(@alignOf(Memory) <= page_size_min);
    assert(address_limit % page_size_min == 0);
    assert(node.production.bytes >= journal.replacement_max * c.max_block);
}

pub const Storage = struct {
    memory: *Memory,
    arena: []align(page_size_min) u8,
    mapping: []align(page_size_min) const u8,

    pub fn open(file: std.fs.File) !Storage {
        const arena = try p.mmap(
            null,
            @sizeOf(Memory),
            p.PROT.READ | p.PROT.WRITE,
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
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
        assert(arena.len == @sizeOf(Memory));
        return .{ .memory = @ptrCast(arena.ptr), .arena = arena, .mapping = mapping };
    }

    pub fn close(self: *const Storage) void {
        assert(self.arena.len == @sizeOf(Memory));
        assert(self.mapping.len == address_limit);
        p.munmap(self.mapping);
        p.munmap(self.arena);
    }
};
