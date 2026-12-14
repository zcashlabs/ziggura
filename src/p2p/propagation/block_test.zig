//! Exercise the real service, wire codec and admission path. Every receiver is given
//! short-lived stream bytes. Proofs from previous reads must survive buffer reuse.
const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const bp = @import("block.zig");
const body = @import("../../wire/root.zig").propagation.body;
const wire = @import("../../wire/root.zig").propagation.wire;
const fix = @import("../../testing/root.zig").v7_admission_fixture;
const index = @import("../../state/root.zig").index;
const service = @import("../../node/root.zig").service;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const now: u32 = 1_900_000_000;
const alloc = testing.allocator;
const rules = @import("../../chain/root.zig").rules;

const Lab = struct {
    memory: node.Trial.Memory,
    data: service.Memory,
    disk_bytes: [2][512 * 1024]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    owner: service.Trial,
    sender: bp.Publisher,
    receiver: bp.Block,
    frame: [wire.data_frame_cap]u8,

    fn init(self: *Lab) !void {
        const disk = &self.disk_bytes;
        self.disk = journal.FaultStore.init(&disk[0], &disk[1]);
        try self.host.open_profile(&self.memory, &self.disk, .regtest, @splat(1), now, true);
        try self.owner.init(&self.host, &self.data, 99455);
        self.sender.init(@splat(52));
        self.receiver.init();
        self.owner.template_source = self.sender.template_source();
        assert(self.host.head.modern);
        assert(self.sender.current(&self.host.head) == null);
    }

    fn from_wire(self: *Lab, slot: *const bp.Block) !void {
        var meta = try slot.metadata();
        const encoded = try wire.encode_header_meta_frame(&self.frame, &meta, wire.data_frame_cap);
        const decoded = try wire.decode_data_frame_exact(encoded, wire.data_frame_cap);
        const receiver = &self.receiver;
        const head = &self.host.head;
        try receiver.admit(head, &decoded.message.header_meta, now);
        assert(receiver.height == head.chain.height + 1);
        assert(std.mem.eql(u8, &receiver.id, &slot.id));
        @memset(self.frame[0..encoded.len], 0xaa);
    }

    fn deliver(self: *Lab, slot: *const bp.Block, i: u32) !body.Outcome {
        var proof: body.Proof = undefined;
        var p = try slot.part(i, &proof);
        const encoded = try wire.encode_part_frame(&self.frame, &p, wire.data_frame_cap);
        const decoded = try wire.decode_data_frame_exact(encoded, wire.data_frame_cap);
        assert(decoded.message == .part);
        assert(decoded.message.part.index == i);
        const result = try self.receiver.accept(&decoded.message.part);
        @memset(self.frame[0..encoded.len], 0x55);
        return result;
    }

    fn payment(self: *Lab) !c.Hash {
        const id = self.owner.lookup.block_entry(1, 0).?.txid;
        const coin = try self.host.index.lookup(index.outpoint(id, 0), false);
        assert(coin.coinbase);
        assert(coin.amount > 1_000_000);
        // Keep the output small. Push and drop enough script data to require
        // three source shards without crossing the consensus script budget.
        const one = [_]u8{ 0x4d, 0x00, 0x02 } ++ ([_]u8{0x42} ** 512) ++ [_]u8{0x75};
        const script = one ** 18;
        var raw: [16384]u8 = undefined;
        const tx = try fix.build_v7_tx(&raw, .{
            .leg_in = &.{.{ .hash = id, .index = 0, .script_sig = &script }},
            .leg_out = &.{.{ .value = @intCast(coin.amount - 1_000_000), .script = &.{0x51} }},
            .delta_t = 1_000_000,
            .delta_fee = -1_000_000,
        });
        const receipt = try self.owner.submit(tx, now);
        return receipt.ids.txid;
    }
};

test "bp_block only offers durable candidates, resolves empty bodies across NU7 and NU8" {
    const lab = try alloc.create(Lab);
    defer alloc.destroy(lab);
    try lab.init();
    const owner = &lab.owner;
    const sender = &lab.sender;
    const receiver = &lab.receiver;
    const host = &lab.host;
    var height: u32 = 1;
    while (height <= 26) : (height += 1) {
        const previous = sender.current(&host.head);
        const raw = try owner.candidate();
        const slots = &sender.slots;
        const slot = &slots[sender.staging];
        try testing.expect(previous == sender.current(&host.head));
        try testing.expect(previous != slot);
        try testing.expectEqual(height, slot.height);
        const expected: rules.Epoch = if (height < 25) .nu7 else .nu8;
        try testing.expectEqual(expected, slot.active);
        try lab.from_wire(slot);
        try testing.expectEqualSlices(u8, raw, receiver.raw().?);
        const parts = &receiver.parts;
        try testing.expectEqual(0, parts.count);
        try owner.accept(receiver.raw().?, now);
        try testing.expect(sender.current(&host.head) == slot);
        const meta = try slot.metadata();
        try testing.expectError(error.WrongParent, receiver.admit(&host.head, &meta, now));
        try testing.expectEqualSlices(u8, raw, receiver.raw().?);
    }
    const tip = host.catalog.tip();
    lab.disk.crash_drop_unflushed();
    try host.open_profile(&lab.memory, &lab.disk, .regtest, @splat(2), now, true);
    try testing.expectEqualSlices(u8, &tip, &host.catalog.tip());
    try testing.expectEqual(26, host.catalog.height);
}

test "bp_block commits v7 payment, repairs a lost shard, validates and reopens" {
    const lab = try alloc.create(Lab);
    defer alloc.destroy(lab);
    try lab.init();
    const owner = &lab.owner;
    const sender = &lab.sender;
    const receiver = &lab.receiver;
    const host = &lab.host;
    owner.template_source = null;
    _ = try owner.generate(100, now);
    owner.template_source = lab.sender.template_source();
    const txid = try lab.payment();
    const raw = try owner.candidate();
    const slots = &sender.slots;
    const slot = &slots[sender.staging];
    const coding = &slot.parts.coding;
    try testing.expectEqual(3, coding.k);
    try testing.expectEqual(4, coding.n);
    try testing.expectEqual(2, coding.tx_count);
    try lab.from_wire(slot);
    try testing.expectEqual(.accepted, try lab.deliver(slot, 3));
    try testing.expectEqual(.duplicate, try lab.deliver(slot, 3));
    try testing.expectEqual(.accepted, try lab.deliver(slot, 0));
    try testing.expect(receiver.raw() == null);
    try testing.expectEqual(.complete, try lab.deliver(slot, 2));
    const parts = &receiver.parts;
    try testing.expectEqual(2, parts.sources);
    try testing.expectEqualSlices(u8, raw, receiver.raw().?);
    try owner.accept(receiver.raw().?, now);
    const pending = &owner.pending;
    try testing.expectEqual(0, pending.pool.count);
    try testing.expectEqual(101, host.head.chain.height);
    try testing.expectEqualSlices(u8, &txid, &owner.lookup.block_entry(101, 1).?.txid);
    lab.disk.crash_drop_unflushed();
    try host.open_profile(&lab.memory, &lab.disk, .regtest, @splat(11), now, true);
    try testing.expectEqualSlices(u8, &slot.id, &host.catalog.tip());
    _ = try @import("../../node/root.zig").invariants.check(host);
}

test "bp_block refuses unbound metadata before replacing an active slot" {
    const lab = try alloc.create(Lab);
    defer alloc.destroy(lab);
    try lab.init();
    const owner = &lab.owner;
    const sender = &lab.sender;
    const receiver = &lab.receiver;
    _ = try owner.generate(1, now);
    const raw = try owner.candidate();
    const slots = &sender.slots;
    const slot = &slots[sender.staging];
    const host = &lab.host;
    const current = &host.head;
    const original = try slot.metadata();
    try receiver.admit(current, &original, now);
    var meta = original;
    meta.binding.light_client_root[3] ^= 1;
    try testing.expectError(error.WrongHistoryRoot, receiver.admit(current, &meta, now));
    meta = original;
    meta.coding.k += 1;
    try testing.expectError(error.CodingMismatch, receiver.admit(current, &meta, now));
    meta = original;
    meta.part_root[0] ^= 1;
    try testing.expectError(error.CommitmentHashMismatch, receiver.admit(current, &meta, now));
    meta = original;
    meta.proposer_node[31] ^= 1;
    try testing.expectError(error.CommitmentHashMismatch, receiver.admit(current, &meta, now));
    meta = original;
    meta.binding.auth_siblings.bytes = &.{1};
    try testing.expectError(error.BadPathLength, receiver.admit(current, &meta, now));
    meta = original;
    meta.header = raw[0 .. meta.header.len + 1];
    try testing.expectError(error.TrailingData, receiver.admit(current, &meta, now));
    try testing.expectEqualSlices(u8, raw, receiver.raw().?);
    try testing.expectEqual(1, host.catalog.height);
    try testing.expectEqual(1, host.log.tip().height);
}
