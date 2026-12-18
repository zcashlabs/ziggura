//! Deterministic integration tests for `src/p2p/propagation/mesh.zig` driving real Modern Regtest
//! published candidates through `service.Trial`, `bp_block`, and `bp_wire` without sockets.
//!
//! Covers `bp_mesh.Mesh` coordination not tested by `bp_block_test.zig`:
//! - Peer attach/detach guards (`DuplicatePeer`), proposer seed planning (`actions`),
//!   positive RS parity recovery (`stats.recovered`), and non-proposer `.cover` forwarding
//!   with proposer-loop suppression.
//! - Competing chain / wrong parent deferral, single active claim protection, stale-claim
//!   fallback when ordinary sync advances the tip, `WrongNetwork`, and `WrongSolution`.
//! - Deadline immutability under re-admitted metadata, exact expiration fallback, retired-id
//!   deferral, and verified unchanged ledger digest/invariants before ordinary sync.
//! - Ordinary sync fallback on cryptographic `CodewordMismatch`, transient invalid-part
//!   isolation, consensus rejection on publish (`FutureTimestamp`), and fail-closed
//!   `RecoveryRequired` on durable store failure with clean crash-drop recovery.
//!
//! Provenance:
//! - Zakura BPv1 mesh coordination and wire framing: `src/p2p/propagation/mesh.zig`,
//!   `src/p2p/propagation/block.zig`,
//!   `src/wire/propagation/wire.zig`, `src/p2p/propagation/seeds.zig`,
//!   `src/wire/propagation/commitment.zig` (MIT OR Apache-2.0).
//! - Clean-room Zig test suite for `ziggura`. Zero sockets, zero wall-clock reads.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const bp = @import("block.zig");
const body = @import("../../wire/root.zig").propagation.body;
const bp_commit = @import("../../wire/root.zig").propagation.commitment;
const mesh_mod = @import("mesh.zig");
const wire = @import("../../wire/root.zig").propagation.wire;
const fix = @import("../../testing/root.zig").v7_admission_fixture;
const index = @import("../../state/root.zig").index;
const journal = @import("../../storage/root.zig").journal;
const node = @import("../../node/root.zig").host;
const regtest = @import("../../node/root.zig").regtest;
const service = @import("../../node/root.zig").service;
const state_digest = @import("../../node/root.zig").digest;
const state_invariants = @import("../../node/root.zig").invariants;

const alloc = testing.allocator;
const base_now: u32 = 1_900_000_000;
const t0_ms: u64 = 10_000;

const Peer = struct {
    memory: node.Trial.Memory,
    data: service.Memory,
    disk_bytes: [2][512 * 1024]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    owner: service.Trial,
    mesh: mesh_mod.Mesh,
    frame: [wire.data_frame_cap]u8,
    ws: [node.small.index.cells]u32,

    fn init(self: *Peer, tag: u8, modern: bool, salt: u64) !void {
        assert(tag > 0);
        const disk = &self.disk_bytes;
        self.disk = journal.FaultStore.init(&disk[0], &disk[1]);
        try self.host.open_profile(
            &self.memory,
            &self.disk,
            .regtest,
            @splat(tag),
            base_now,
            modern,
        );
        try self.owner.init(&self.host, &self.data, salt);
        const mesh = &self.mesh;
        mesh.init(@splat(tag));
        self.owner.template_source = mesh.publisher.template_source();
        assert(self.host.head.modern == modern);
        assert(mesh.claim == null);
    }

    fn digest(self: *Peer) !c.Hash {
        const rep = try state_invariants.check(&self.host);
        assert(rep.height == self.host.catalog.height);
        const h = try state_digest.compute(&self.host, &self.ws);
        assert(h.len == 32);
        return h;
    }

    fn sync_from(self: *Peer, src: *const Peer, from_height: u32) !void {
        assert(from_height >= 1);
        assert(src.host.catalog.height >= from_height);
        var h: u32 = from_height;
        while (h <= src.host.catalog.height) : (h += 1) {
            const raw = try src.host.catalog.at(h);
            try self.owner.accept(raw, base_now);
        }
        assert(self.host.catalog.height == src.host.catalog.height);
    }

    fn submit_multipart_payment(self: *Peer) !c.Hash {
        const id = self.owner.lookup.block_entry(1, 0).?.txid;
        const coin = try self.host.index.lookup(index.outpoint(id, 0), false);
        assert(coin.coinbase and coin.amount > 1_000_000);
        // Push-and-drop script expands body across 3 source shards (k=3, n=4) within budget.
        const one = [_]u8{ 0x4d, 0x00, 0x02 } ++ ([_]u8{0x42} ** 512) ++ [_]u8{0x75};
        const script = one ** 18;
        var raw: [16_384]u8 = undefined;
        const tx = try fix.build_v7_tx(&raw, .{
            .leg_in = &.{.{ .hash = id, .index = 0, .script_sig = &script }},
            .leg_out = &.{.{ .value = @intCast(coin.amount - 1_000_000), .script = &.{0x51} }},
            .delta_t = 1_000_000,
            .delta_fee = -1_000_000,
        });
        const receipt = try self.owner.submit(tx, base_now);
        assert(self.owner.pending.pool.count == 1);
        return receipt.ids.txid;
    }

    fn admit_from(
        self: *Peer,
        slot: *const bp.Block,
        now_ms: u64,
        now_s: u32,
        allow: bool,
        stats: *mesh_mod.Stats,
    ) !mesh_mod.Admission {
        var meta = try slot.metadata();
        const encoded = try wire.encode_header_meta_frame(&self.frame, &meta, wire.data_frame_cap);
        const decoded = try wire.decode_data_frame_exact(encoded, wire.data_frame_cap);
        assert(decoded.message == .header_meta);
        const mesh = &self.mesh;
        const res = try mesh.admit(
            &self.owner,
            &decoded.message.header_meta,
            now_ms,
            now_s,
            allow,
            stats,
        );
        @memset(self.frame[0..encoded.len], 0xaa);
        assert(encoded.len <= self.frame.len);
        return res;
    }

    fn deliver_part(
        self: *Peer,
        slot: *const bp.Block,
        part_index: u32,
        now_ms: u64,
        now_s: u32,
        stats: *mesh_mod.Stats,
    ) !mesh_mod.Admission {
        var proof: body.Proof = undefined;
        var part = try slot.part(part_index, &proof);
        const encoded = try wire.encode_part_frame(&self.frame, &part, wire.data_frame_cap);
        const decoded = try wire.decode_data_frame_exact(encoded, wire.data_frame_cap);
        assert(decoded.message == .part and decoded.message.part.index == part_index);
        const mesh = &self.mesh;
        const res = try mesh.receive(
            &self.owner,
            &decoded.message.part,
            now_ms,
            now_s,
            stats,
        );
        @memset(self.frame[0..encoded.len], 0x55);
        assert(encoded.len <= self.frame.len);
        return res;
    }
};

fn build_bad_codeword_block(proposer: *Peer, salt: u64) !*bp.Block {
    const pm = &proposer.mesh;
    const publisher = &pm.publisher;
    const slots = &publisher.slots;
    const slot = &slots[publisher.staging];
    const parts = &slot.parts;
    const coding = parts.coding;
    assert(coding.k == 3 and coding.n == 4);

    // Flip 1 byte in parity shard 3 and re-commit the corrupted part root into coinbase+header.
    parts.bytes[3 * coding.part_bytes] ^= 0x55;
    const total = coding.n * coding.part_bytes;
    try parts.merkle.init(coding, parts.bytes[0..total]);
    parts.root = parts.merkle.root();

    const fields = bp_commit.CommitmentFields{
        .chain_id = bp_commit.chain_id(.regtest),
        .coding = coding,
        .part_root = parts.root,
        .proposer_node = publisher.node_id,
    };
    const params: regtest.Params = .{
        .tag = salt,
        .nonce = salt ^ 0xb727_aab5_d9a1_df90,
        .bp_commitment = bp_commit.commit_hash(fields),
    };
    const raw = try regtest.modern_template(
        &proposer.host.head,
        params,
        &proposer.owner.pending.pool,
        &proposer.data.assembly,
        &slot.bytes,
    );
    const parsed = try block.Parsed.parse(raw, .regtest);
    var paths: bp_commit.PathWorkspace = undefined;
    const after = try bp_commit.coinbase_paths(&parsed, &paths);
    slot.id = parsed.header.hash;
    slot.depth = @intCast(after.txid_siblings.len);
    @memcpy(slot.txids[0..slot.depth], after.txid_siblings);
    @memcpy(slot.auth[0..slot.depth], after.auth_siblings);
    slot.len = @intCast(raw.len);
    assert(slot.phase == .assembled);
    return slot;
}

test "bp_mesh: positive parity recovery, proposer seed plan, and relay forwarding" {
    const proposer = try alloc.create(Peer);
    defer alloc.destroy(proposer);
    const receiver = try alloc.create(Peer);
    defer alloc.destroy(receiver);
    try proposer.init(0x11, true, 1001);
    try receiver.init(0x22, true, 2002);
    const pm = &proposer.mesh;
    const rm = &receiver.mesh;

    // Advance both peers to height 100 so height 101 can spend block 1's mature coinbase.
    proposer.owner.template_source = null;
    _ = try proposer.owner.generate(100, base_now);
    proposer.owner.template_source = pm.publisher.template_source();
    try receiver.sync_from(proposer, 1);

    const txid = try proposer.submit_multipart_payment();
    const raw = try proposer.owner.candidate();
    try proposer.owner.accept(raw, base_now);
    const offered = pm.offer(&proposer.host.head).?;
    const offered_parts = &offered.parts;
    try testing.expectEqual(@as(u32, 3), offered_parts.coding.k);
    try testing.expectEqual(@as(u32, 4), offered_parts.coding.n);

    // Peer attach/detach invariants and proposer seed planning.
    const recv_id: c.Hash = @splat(0x22);
    const peer2_id: c.Hash = @splat(0x33);
    try pm.attach(0, recv_id);
    try testing.expectError(error.DuplicatePeer, pm.attach(0, peer2_id));
    try testing.expectError(error.DuplicatePeer, pm.attach(1, recv_id));
    try pm.attach(1, peer2_id);
    // Unready peer receives empty action masks before ready=true.
    try testing.expectEqual(@as(mesh_mod.Mask, 0), try pm.actions(0, offered, .relay));
    pm.peers[0].?.ready = true;
    pm.peers[1].?.ready = true;

    const r0 = try pm.actions(0, offered, .relay);
    const c0 = try pm.actions(0, offered, .cover);
    const d0 = try pm.actions(0, offered, .direct);
    const r1 = try pm.actions(1, offered, .relay);
    try testing.expect(pm.planned != null);
    try testing.expect(mesh_mod.same(pm.planned.?, offered.id));
    try testing.expectEqual(@as(mesh_mod.Mask, 0), r0 & c0);
    try testing.expectEqual(@as(mesh_mod.Mask, 0), r0 & d0);
    try testing.expect((r0 | r1) != 0);
    pm.detach(1);
    try testing.expectEqual(@as(mesh_mod.Mask, 0), try pm.actions(1, offered, .relay));

    // Deliver metadata + 3 shards using parity shard 3 (missing source shard 1).
    var stats = mesh_mod.Stats{};
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(offered, t0_ms, base_now, true, &stats),
    );
    try rm.attach(0, @splat(0x11));
    try rm.attach(1, @splat(0x44));
    rm.peers[0].?.ready = true;
    rm.peers[1].?.ready = true;
    // The proposer flags index 1. Its bytes will come from parity repair, not
    // this connection. The holder must forward exactly the flagged index.
    const expected_relay = mesh_mod.mask(1);
    const pending = rm.pending().?;
    try testing.expectError(
        error.InvalidRelayClaim,
        rm.pushed(1, pending, expected_relay, true, t0_ms),
    );
    try rm.pushed(0, pending, expected_relay, true, t0_ms);
    try testing.expectError(
        error.InvalidRelayClaim,
        rm.pushed(0, pending, mesh_mod.mask(2), true, t0_ms),
    );
    const deadline = rm.claim.?.deadline_ms;
    try testing.expect(rm.find(&receiver.host.head, offered.id) != null);
    // Re-admitting metadata returns .known without extending deadline.
    try testing.expectEqual(
        mesh_mod.Admission.known,
        try receiver.admit_from(offered, t0_ms + 900, base_now, true, &stats),
    );
    try testing.expectEqual(deadline, rm.claim.?.deadline_ms);

    // R5 (Spec 07 §4.2 rule 4): malformed coding for an already-admitted block still fails!
    var bad_known_meta = try offered.metadata();
    bad_known_meta.coding.codec_id = 99;
    try testing.expectError(
        error.UnsupportedCodec,
        rm.admit(&receiver.owner, &bad_known_meta, t0_ms + 900, base_now, true, &stats),
    );
    bad_known_meta = try offered.metadata();
    bad_known_meta.coding.n += 1;
    try testing.expectError(
        error.CodingMismatch,
        rm.admit(&receiver.owner, &bad_known_meta, t0_ms + 900, base_now, true, &stats),
    );

    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(offered, 3, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(offered, 0, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.accepted,
        try receiver.deliver_part(offered, 2, t0_ms + 901, base_now, &stats),
    );

    try testing.expectEqual(@as(u64, 1), stats.accepted);
    try testing.expectEqual(@as(u64, 1), stats.recovered);
    try testing.expectEqual(@as(u64, 3), stats.parts_received);
    try testing.expectEqual(@as(u64, 0), stats.fallbacks);
    try testing.expect(rm.claim == null);
    try testing.expectEqualSlices(u8, &offered.id, &receiver.host.catalog.tip());
    try testing.expectEqualSlices(u8, &txid, &receiver.owner.lookup.block_entry(101, 1).?.txid);
    try testing.expectEqual(try proposer.digest(), try receiver.digest());

    // Non-proposer forwarding: offers held block, relays ONLY flagged parts as .cover, never
    // loops back to proposer, and never emits .relay actions.
    const held = rm.offer(&receiver.host.head).?;
    try testing.expect(mesh_mod.same(held.id, offered.id));
    try testing.expectEqual(@as(mesh_mod.Mask, 0), try rm.actions(0, held, .cover));
    try testing.expectEqual(@as(mesh_mod.Mask, 0), try rm.actions(1, held, .relay));
    try testing.expectEqual(expected_relay, try rm.actions(1, held, .cover));
}

test "bp_mesh: competing chain, wrong parent, stale claim fallback, and guards" {
    const proposer = try alloc.create(Peer);
    defer alloc.destroy(proposer);
    const rival = try alloc.create(Peer);
    defer alloc.destroy(rival);
    const receiver = try alloc.create(Peer);
    defer alloc.destroy(receiver);
    try proposer.init(0x11, true, 3001);
    try rival.init(0x33, true, 4001);
    try receiver.init(0x22, true, 5001);
    const pm = &proposer.mesh;
    const vm = &rival.mesh;
    const rm = &receiver.mesh;

    // Sync all three peers to height 100.
    proposer.owner.template_source = null;
    _ = try proposer.owner.generate(100, base_now);
    proposer.owner.template_source = pm.publisher.template_source();
    try rival.sync_from(proposer, 1);
    try receiver.sync_from(proposer, 1);

    const before_digest = try receiver.digest();
    var stats = mesh_mod.Stats{};

    // 1. Ahead / unknown parent (height 102 offered while receiver is at height 100) -> .deferred.
    _ = try proposer.submit_multipart_payment();
    const raw_a = try proposer.owner.candidate();
    try proposer.owner.accept(raw_a, base_now);
    const slot_a = pm.offer(&proposer.host.head).?;

    // Mine height 102 on proposer (empty body) and send to receiver at height 100.
    const raw_102 = try proposer.owner.candidate();
    try proposer.owner.accept(raw_102, base_now);
    const slot_102 = pm.offer(&proposer.host.head).?;
    try testing.expectEqual(
        mesh_mod.Admission.deferred,
        try receiver.admit_from(slot_102, t0_ms, base_now, true, &stats),
    );
    try testing.expect(rm.claim == null);
    try testing.expectEqual(before_digest, try receiver.digest());

    // 2. allow=false -> .deferred without opening a claim.
    try testing.expectEqual(
        mesh_mod.Admission.deferred,
        try receiver.admit_from(slot_a, t0_ms, base_now, false, &stats),
    );
    try testing.expect(rm.claim == null);

    // 3. Admit height-101 multi-part candidate A, then offer competing candidate B at height 101.
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(slot_a, t0_ms, base_now, true, &stats),
    );
    const raw_b = try rival.owner.candidate();
    try rival.owner.accept(raw_b, base_now);
    const slot_b = vm.offer(&rival.host.head).?;
    try testing.expect(!mesh_mod.same(slot_a.id, slot_b.id));

    // Competing block while claim is active -> .deferred; active claim stays on A.
    try testing.expectEqual(
        mesh_mod.Admission.deferred,
        try receiver.admit_from(slot_b, t0_ms + 10, base_now, true, &stats),
    );
    try testing.expect(mesh_mod.same(rm.pending().?.id, slot_a.id));

    // 4. Ordinary sync advances receiver onto competing chain B while claim A is in-flight.
    //    Delivering A's parts through completion must detect parent mismatch in publish() ->
    //    .fallback, retire A, and leave receiver cleanly on competing chain B!
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(slot_a, 0, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(slot_a, 1, t0_ms + 901, base_now, &stats),
    );
    try receiver.owner.accept(raw_b, base_now);
    const b_digest = try receiver.digest();

    try testing.expectEqual(
        mesh_mod.Admission.fallback,
        try receiver.deliver_part(slot_a, 2, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(@as(u64, 1), stats.fallbacks);
    try testing.expect(rm.claim == null);
    try testing.expect(mesh_mod.same(rm.retired.?, slot_a.id));
    try testing.expectEqual(b_digest, try receiver.digest());

    // 5. WrongSolution (truncated header != 177 bytes) and WrongNetwork (classic non-modern).
    var bad_meta = try slot_b.metadata();
    bad_meta.header = bad_meta.header[0..140];
    try testing.expectError(
        error.WrongSolution,
        rm.admit(&receiver.owner, &bad_meta, t0_ms + 20, base_now, true, &stats),
    );

    const classic = try alloc.create(Peer);
    defer alloc.destroy(classic);
    try classic.init(0x44, false, 6001);
    const cm = &classic.mesh;
    const good_meta = try slot_b.metadata();
    try testing.expectError(
        error.WrongNetwork,
        cm.admit(&classic.owner, &good_meta, t0_ms, base_now, true, &stats),
    );
    try testing.expectEqual(@as(u32, 0), classic.host.catalog.height);
}

test "bp_mesh: deadline expiration, retired id deferral, and unchanged ledger state" {
    const proposer = try alloc.create(Peer);
    defer alloc.destroy(proposer);
    const receiver = try alloc.create(Peer);
    defer alloc.destroy(receiver);
    try proposer.init(0x11, true, 7001);
    try receiver.init(0x22, true, 8001);
    const pm = &proposer.mesh;
    const rm = &receiver.mesh;

    proposer.owner.template_source = null;
    _ = try proposer.owner.generate(100, base_now);
    proposer.owner.template_source = pm.publisher.template_source();
    try receiver.sync_from(proposer, 1);

    _ = try proposer.submit_multipart_payment();
    const raw = try proposer.owner.candidate();
    try proposer.owner.accept(raw, base_now);
    const offered = pm.offer(&proposer.host.head).?;
    const offered_parts = &offered.parts;

    const before_digest = try receiver.digest();
    var stats = mesh_mod.Stats{};

    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(offered, t0_ms, base_now, true, &stats),
    );
    const expected_deadline = t0_ms + 2_000 + (offered_parts.coding.body_bytes / 100);
    try testing.expectEqual(expected_deadline, rm.claim.?.deadline_ms);

    // Partial arrival + replayed metadata must not extend deadline or modify ledger.
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(offered, 0, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.known,
        try receiver.admit_from(offered, expected_deadline - 1, base_now, true, &stats),
    );
    try testing.expectEqual(expected_deadline, rm.claim.?.deadline_ms);

    // 1 ms before deadline: claim still live.
    rm.expire(&receiver.host.head, expected_deadline - 1, &stats);
    try testing.expect(rm.claim != null);
    try testing.expectEqual(@as(u64, 0), stats.fallbacks);

    // At exact deadline: expires, retires id, increments fallback, clears pending claim.
    rm.expire(&receiver.host.head, expected_deadline, &stats);
    try testing.expect(rm.claim == null);
    try testing.expect(rm.pending() == null);
    try testing.expectEqual(@as(u64, 1), stats.fallbacks);
    try testing.expect(mesh_mod.same(rm.retired.?, offered.id));

    // Late part fails with NoClaim; re-admitting retired metadata defers to ordinary sync.
    try testing.expectError(
        error.NoClaim,
        receiver.deliver_part(offered, 1, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.deferred,
        try receiver.admit_from(offered, expected_deadline + 50, base_now, true, &stats),
    );
    try testing.expectEqual(before_digest, try receiver.digest());

    // Ordinary sync fallback delivers the full block and converges to proposer state.
    try receiver.owner.accept(raw, base_now);
    try testing.expectEqual(try proposer.digest(), try receiver.digest());
}

test "bp_mesh: bad codeword and publish rejection fall back to ordinary sync" {
    const proposer = try alloc.create(Peer);
    defer alloc.destroy(proposer);
    const receiver = try alloc.create(Peer);
    defer alloc.destroy(receiver);
    try proposer.init(0x11, true, 9001);
    try receiver.init(0x22, true, 9002);
    const pm = &proposer.mesh;
    const rm = &receiver.mesh;
    const publisher = &pm.publisher;

    proposer.owner.template_source = null;
    _ = try proposer.owner.generate(100, base_now);
    proposer.owner.template_source = publisher.template_source();
    try receiver.sync_from(proposer, 1);

    _ = try proposer.submit_multipart_payment();
    const honest_raw_slice = try proposer.owner.candidate();
    var honest_raw: [32_768]u8 = undefined;
    assert(honest_raw_slice.len <= honest_raw.len);
    @memcpy(honest_raw[0..honest_raw_slice.len], honest_raw_slice);
    const honest_bytes = honest_raw[0..honest_raw_slice.len];

    // 1. Tamper parity shard + re-commit root -> valid proofs, cryptographic CodewordMismatch.
    const bad_slot = try build_bad_codeword_block(proposer, 9001);
    const before_digest = try receiver.digest();
    var stats = mesh_mod.Stats{};

    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(bad_slot, t0_ms, base_now, true, &stats),
    );
    // An unauthenticated wrong-block part returns error WITHOUT retiring the active claim.
    var bad_proof: body.Proof = undefined;
    var wrong_part = try bad_slot.part(0, &bad_proof);
    wrong_part.block_id[0] ^= 0xff;
    try testing.expectError(
        error.WrongBlockId,
        rm.receive(&receiver.owner, &wrong_part, t0_ms, base_now, &stats),
    );
    try testing.expect(rm.claim != null);

    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(bad_slot, 3, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(bad_slot, 0, t0_ms + 901, base_now, &stats),
    );
    // Final shard triggers RS restore -> CodewordMismatch -> phase=.failed -> .fallback!
    try testing.expectEqual(
        mesh_mod.Admission.fallback,
        try receiver.deliver_part(bad_slot, 2, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(@as(u64, 1), stats.fallbacks);
    try testing.expect(rm.claim == null);
    try testing.expect(mesh_mod.same(rm.retired.?, bad_slot.id));
    try testing.expectEqual(before_digest, try receiver.digest());

    // 2. Real honest candidate rejected at publish() time (FutureTimestamp) -> .fallback!
    proposer.owner.salt += 1;
    _ = try proposer.owner.candidate();
    const good_slots = &publisher.slots;
    const good_slot = &good_slots[publisher.staging];
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(good_slot, t0_ms + 100, base_now, true, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(good_slot, 0, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(good_slot, 1, t0_ms + 901, base_now, &stats),
    );
    // Receiver clock jumps earlier than header.time - 2h on final part -> accept fails cleanly.
    const block_time = std.mem.readInt(u32, good_slot.bytes[100..104], .little);
    const too_early: u32 = block_time - 10_000;
    try testing.expectEqual(
        mesh_mod.Admission.fallback,
        try receiver.deliver_part(good_slot, 2, t0_ms + 901, too_early, &stats),
    );
    try testing.expectEqual(@as(u64, 2), stats.fallbacks);
    try testing.expect(rm.claim == null);
    try testing.expectEqual(before_digest, try receiver.digest());

    // 3. Durable store fault during publish() fails closed with RecoveryRequired, not fallback.
    proposer.owner.salt += 1;
    _ = try proposer.owner.candidate();
    const slot3 = &good_slots[publisher.staging];
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.admit_from(slot3, t0_ms + 200, base_now, true, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(slot3, 0, t0_ms + 901, base_now, &stats),
    );
    try testing.expectEqual(
        mesh_mod.Admission.admitted,
        try receiver.deliver_part(slot3, 1, t0_ms + 901, base_now, &stats),
    );
    receiver.disk.fail_sync_countdown = 0;
    try testing.expectError(
        error.RecoveryRequired,
        receiver.deliver_part(slot3, 2, t0_ms + 901, base_now, &stats),
    );
    try testing.expect(receiver.host.stopped);

    // Recover from disk, clear stale mesh claim, then accept honest block via ordinary sync.
    receiver.disk.crash_drop_unflushed();
    receiver.disk.clear_faults();
    try receiver.host.open_profile(
        &receiver.memory,
        &receiver.disk,
        .regtest,
        @splat(0x23),
        base_now,
        true,
    );
    try receiver.owner.init(&receiver.host, &receiver.data, 9003);
    try testing.expectEqual(before_digest, try receiver.digest());
    try receiver.owner.accept(honest_bytes, base_now);
    try testing.expectEqual(@as(u32, 101), receiver.host.catalog.height);
    _ = try state_invariants.check(&receiver.host);
}
