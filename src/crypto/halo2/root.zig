//! Native Zig Halo 2 public verifier for Zcash Orchard and Ironwood Action proofs.
//!
//! Verifies single proofs covering 1..=632 Actions across all three pinned circuit
//! versions (`insecure`, `fixed`, `post_nu6_3`) using caller-owned `Workspace` memory
//! with zero heap allocation and no recursion.
//!
//! Protocol structure and verification equations follow the Zcash Protocol Specification,
//! Halo 2 (`halo2_proofs`, MIT OR Apache-2.0), and `zakura-sensei`
//! (`src/native/verifier/mod.rs`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const vesta = @import("../pasta/vesta.zig");
const vesta_fixed = @import("../pasta/vesta_fixed.zig");
const halo_keys = @import("keys.zig");
const halo_gates = @import("gates.zig");
const fast_gates = @import("fast_gates.zig");
const queries = @import("queries.zig");
const opening = @import("opening.zig");
const transcript = @import("transcript.zig");

pub const Fp = pallas.Fp;
pub const Fq = pallas.Fq;
pub const Point = vesta.Point;
pub const Version = halo_keys.Version;
pub const Keys = halo_keys.Keys;

/// Public inputs for one Orchard or Ironwood Action in circuit instance-column order:
/// `[anchor, cv_x, cv_y, nf_old, rk_x, rk_y, cmx, enable_spend, enable_output,
/// disable_cross_address]`. Historical versions use the first 9 slots and require slot 9 == 0.
pub const Statement = [queries.instance_value_count]Fp;

/// Maximum combined Actions and proofs in a single randomized batch verification call.
pub const max_batch_actions: u32 = 128;
pub const max_batch_proofs: u32 = 64;

/// One proof item inside a cross-bundle / cross-transaction randomized Halo 2 batch.
pub const BatchItem = struct {
    statements: []const Statement,
    proof: []const u8,
};

pub const Error = error{
    KeyVersionMismatch,
    InvalidActionCount,
    InvalidStatement,
    InvalidProofLength,
    InvalidProof,
};

const coeff_offset: u32 = 0;
const fixed_offset: u32 = coeff_offset + queries.n;
const sigma_offset: u32 = fixed_offset + queries.fixed_columns;
const instance_offset: u32 = sigma_offset + queries.permutation_column_count;
const blind_slot: u32 = instance_offset + queries.instance_value_count;
const ipa_slot: u32 = blind_slot + 1;
const dynamic_offset: u32 = ipa_slot + 1;
const max_proof_points: u32 =
    queries.fixed_points + queries.action_points * queries.max_actions;
const max_msm_terms: u32 = dynamic_offset + max_proof_points;

comptime {
    assert(fixed_offset == 2048);
    assert(sigma_offset == 2077);
    assert(instance_offset == 2092);
    assert(blind_slot == 2102);
    assert(ipa_slot == 2103);
    assert(dynamic_offset == 2104);
    assert(max_proof_points == 13_937);
    assert(max_msm_terms == 16_041);
    assert(max_msm_terms <= vesta.msm_terms_max);
    assert(max_batch_proofs * queries.fixed_points + max_batch_actions * queries.action_points <=
        max_proof_points);
    assert(halo_gates.gate_count == 193);
    assert(halo_gates.lookup_count == queries.lookup_count);
    assert(halo_gates.fixed_query_count == queries.fixed_queries.len);
    assert(halo_gates.advice_query_count == queries.advice_queries.len);
}

const ActionData = struct {
    advice_points: [queries.advice_columns]u32,
    lookup_pair_points: [queries.lookup_count][2]u32,
    permutation_points: [queries.permutation_sets]u32,
    lookup_product_points: [queries.lookup_count]u32,
    instance_eval: Fp,
    advice_evals: [queries.advice_queries.len]Fp,
    permutation_evals: [queries.permutation_sets][3]Fp,
    lookup_evals: [queries.lookup_count][5]Fp,
};

const ValidatedShape = struct {
    action_count: u32,
    instance_len: u32,
    expected_proof_len: u32,
};

const ProofCommitments = struct {
    vanishing_point: u32,
    quotient_points: [queries.quotient_pieces]u32,
    theta: Fp,
    beta: Fp,
    gamma: Fp,
    y: Fp,
    x: Fp,
};

const ProofEvaluations = struct {
    fixed: [queries.fixed_queries.len]Fp,
    vanishing: Fp,
    sigma: [queries.permutation_column_count]Fp,
};

const OpeningResult = struct {
    v: Fp,
    x3: Fp,
};

/// Caller-owned reusable verification scratch covering up to 632 Actions with no heap usage.
pub const Workspace = struct {
    msm_points: [max_msm_terms]Point = undefined,
    msm_affine: [max_msm_terms]vesta_fixed.Affine = undefined,
    msm_scalars: [max_msm_terms]Fp = undefined,
    ipa_scratch: [queries.n]Fp = undefined,
    msm_scratch: vesta_fixed.MsmScratch = .{},
    msm_len: u32 = 0,
    use_affine: bool = false,
    actions: [queries.max_actions]ActionData = undefined,

    fn reset(self: *Workspace, keys: *const Keys) void {
        @memcpy(self.msm_points[coeff_offset..][0..queries.n], &keys.coefficients);
        @memcpy(self.msm_points[fixed_offset..][0..queries.fixed_columns], &keys.fixed);
        @memcpy(
            self.msm_points[sigma_offset..][0..queries.permutation_column_count],
            &keys.sigma,
        );
        @memcpy(
            self.msm_points[instance_offset..][0..queries.instance_value_count],
            &keys.instances,
        );
        self.msm_points[blind_slot] = keys.blind;
        self.msm_points[ipa_slot] = keys.ipa;
        @memset(self.msm_scalars[0..dynamic_offset], Fp.zero);
        self.msm_len = dynamic_offset;
        self.use_affine = false;
        assert(self.msm_len == dynamic_offset);
        assert(self.msm_scalars[0].is_zero());
    }

    fn reset_affine(
        self: *Workspace,
        vk_affine: *const [dynamic_offset - fixed_offset]vesta_fixed.Affine,
    ) void {
        @memcpy(self.msm_affine[fixed_offset..dynamic_offset], vk_affine);
        @memset(self.msm_scalars[0..dynamic_offset], Fp.zero);
        self.msm_len = dynamic_offset;
        self.use_affine = true;
        assert(self.msm_len == dynamic_offset);
        assert(self.msm_scalars[0].is_zero());
    }

    fn append_point(self: *Workspace, reader: *transcript.Reader) Error!u32 {
        assert(self.msm_len >= dynamic_offset);
        assert(self.msm_len < max_msm_terms);
        if (self.use_affine) {
            return self.append_points_batch(reader, 1);
        }
        const point = reader.read_point() catch return error.InvalidProof;
        const slot: u32 = self.msm_len;
        self.msm_points[slot] = point;
        self.msm_scalars[slot] = Fp.zero;
        self.msm_len = slot + 1;
        return slot;
    }

    fn append_points_batch(self: *Workspace, reader: *transcript.Reader, count: u32) Error!u32 {
        assert(count >= 1);
        assert(self.msm_len + count <= max_msm_terms);
        const start: u32 = self.msm_len;
        if (!self.use_affine) {
            for (0..count) |_| _ = try self.append_point(reader);
            return start;
        }
        const need_bytes: u32 = count * 32;
        if (reader.remaining() < need_bytes) return error.InvalidProof;
        const src = reader.bytes[reader.cursor..][0..need_bytes];
        reader.cursor += need_bytes;
        try decode_and_absorb_points(
            &reader.transcript,
            src,
            self.msm_affine[start..][0..count],
        );
        @memset(self.msm_scalars[start..][0..count], Fp.zero);
        self.msm_len = start + count;
        return start;
    }

    fn add_scalar(self: *Workspace, slot: u32, delta: Fp) void {
        assert(slot < self.msm_len);
        assert(self.msm_len <= max_msm_terms);
        self.msm_scalars[slot] = self.msm_scalars[slot].add(delta);
    }
};

fn absorb_affine_bytes(
    tr: *transcript.Transcript,
    raw_x: *const [32]u8,
    y_bytes: *const [32]u8,
) void {
    var buf: [65]u8 = undefined;
    buf[0] = transcript.prefix_point;
    @memcpy(buf[1..33], raw_x);
    buf[32] &= 0x7f;
    @memcpy(buf[33..65], y_bytes);
    assert(buf[0] == transcript.prefix_point);
    assert((buf[32] & 0x80) == 0);
    tr.state.update(&buf);
}

fn decode_and_absorb_points(
    tr: *transcript.Transcript,
    src: []const u8,
    dst: []vesta_fixed.Affine,
) Error!void {
    const count = dst.len;
    assert(src.len == count * 32);
    var i: usize = 0;
    while (i + 8 <= count) : (i += 8) {
        var pts: [8]vesta_fixed.Affine = undefined;
        var ys: [8][32]u8 = undefined;
        vesta_fixed.decode_affine_batch8(src[i * 32 ..][0..256], &pts, &ys) catch {
            return error.InvalidProof;
        };
        inline for (0..8) |lane| {
            dst[i + lane] = pts[lane];
            absorb_affine_bytes(tr, src[(i + lane) * 32 ..][0..32], &ys[lane]);
        }
    }
    while (i + 4 <= count) : (i += 4) {
        var pts: [4]vesta_fixed.Affine = undefined;
        var ys: [4][32]u8 = undefined;
        vesta_fixed.decode_affine_batch4(src[i * 32 ..][0..128], &pts, &ys) catch {
            return error.InvalidProof;
        };
        inline for (0..4) |lane| {
            dst[i + lane] = pts[lane];
            absorb_affine_bytes(tr, src[(i + lane) * 32 ..][0..32], &ys[lane]);
        }
    }
    while (i < count) : (i += 1) {
        var pt: vesta_fixed.Affine = undefined;
        var y_bytes: [32]u8 = undefined;
        vesta_fixed.decode_affine_one(src[i * 32 ..][0..32], &pt, &y_bytes) catch {
            return error.InvalidProof;
        };
        dst[i] = pt;
        absorb_affine_bytes(tr, src[i * 32 ..][0..32], &y_bytes);
    }
    assert(i == count);
}

fn read_scalar_fast(reader: *transcript.Reader) Error!Fp {
    if (reader.remaining() < 32) return error.InvalidProof;
    const raw: [32]u8 = reader.bytes[reader.cursor..][0..32].*;
    const scalar = Fp.from_bytes(raw) catch return error.InvalidProof;
    reader.cursor += 32;
    var buf: [33]u8 = undefined;
    buf[0] = transcript.prefix_scalar;
    @memcpy(buf[1..33], &raw);
    assert(buf[0] == transcript.prefix_scalar);
    assert((buf[32] & 0x80) == 0);
    reader.transcript.state.update(&buf);
    return scalar;
}

const Table = vesta_fixed.SrsTable;
const vk_affine_count: usize = dynamic_offset - fixed_offset;

fn fill_vk_affine(keys: *const Keys, out: *[vk_affine_count]vesta_fixed.Affine) void {
    var cursor: usize = 0;
    for (keys.fixed) |p| {
        out[cursor] = vesta_fixed.Affine.from_point(p);
        cursor += 1;
    }
    for (keys.sigma) |p| {
        out[cursor] = vesta_fixed.Affine.from_point(p);
        cursor += 1;
    }
    for (keys.instances) |p| {
        out[cursor] = vesta_fixed.Affine.from_point(p);
        cursor += 1;
    }
    out[cursor] = vesta_fixed.Affine.from_point(keys.blind);
    out[cursor + 1] = vesta_fixed.Affine.from_point(keys.ipa);
    cursor += 2;
    assert(cursor == vk_affine_count);
    assert(!out[0].is_identity());
}

/// Own the proof scratch and its verification key. Populate the fixed-base table the
/// first time a proof needs it. Never reuse proof-dependent scalars or transcript data.
pub const Verifier = struct {
    workspace: Workspace,
    keys: Keys,
    tables: Table,
    vk_affine: [vk_affine_count]vesta_fixed.Affine,
    loaded: ?Version,

    pub fn init(self: *Verifier) void {
        comptime assert(Table.total_bytes < 8 * 1024 * 1024);
        self.loaded = null;
        assert(self.loaded == null);
    }

    fn ensure_loaded(self: *Verifier, version: Version) halo_keys.Error!void {
        const ks = &self.keys;
        const tbl = &self.tables;
        const vka = &self.vk_affine;
        if (self.loaded != version) {
            self.loaded = null;
            try ks.init(version);
            tbl.init(ks);
            fill_vk_affine(ks, vka);
            self.loaded = version;
        }
        assert(tbl.initialized);
        assert(ks.version == version);
    }

    pub fn check(
        self: *Verifier,
        version: Version,
        statements: []const Statement,
        proof: []const u8,
    ) (Error || halo_keys.Error)!void {
        try self.ensure_loaded(version);
        try verify_equation(
            &self.workspace,
            &self.keys,
            version,
            statements,
            proof,
            &self.tables,
            &self.vk_affine,
        );
    }

    /// Randomized batch verification of up to 64 proofs / 128 total Actions sharing `version`.
    /// Caller MUST supply independent CSPRNG entropy (`rng`) and MUST fall back to individual
    /// `check()` calls in submission order on any error for exact error isolation.
    pub fn check_batch(
        self: *Verifier,
        version: Version,
        items: []const BatchItem,
        rng: std.Random,
    ) (Error || halo_keys.Error)!void {
        if (items.len == 0 or items.len > max_batch_proofs) return error.InvalidActionCount;
        var total_actions: u32 = 0;
        for (items) |item| {
            if (item.statements.len == 0 or item.statements.len > max_batch_actions) {
                return error.InvalidActionCount;
            }
            total_actions += @intCast(item.statements.len);
            if (total_actions > max_batch_actions) return error.InvalidActionCount;
        }
        try self.ensure_loaded(version);
        const ws = &self.workspace;
        const ks = &self.keys;
        const tbl = &self.tables;
        const vka = &self.vk_affine;
        ws.reset_affine(vka);

        for (items, 0..) |item, idx| {
            const weight = if (idx == 0) Fp.one else sample_nonzero_weight(rng);
            try accumulate_proof(
                ws,
                ks,
                version,
                item.statements,
                item.proof,
                tbl,
                weight,
                idx > 0,
            );
        }
        const msm_scalars = &ws.msm_scalars;
        const msm_affine = &ws.msm_affine;
        const msm_len = ws.msm_len;
        const acc = tbl.msm_halo_affine(
            &ws.msm_scratch,
            msm_scalars[0..fixed_offset],
            msm_affine[fixed_offset..msm_len],
            msm_scalars[fixed_offset..msm_len],
        ) catch return error.InvalidProof;
        if (!acc.is_identity()) return error.InvalidProof;
        assert(total_actions <= max_batch_actions);
        assert(ks.version == version);
    }
};

fn sample_nonzero_weight(rng: std.Random) Fp {
    var wide: [64]u8 = undefined;
    rng.bytes(&wide);
    const w = Fp.from_bytes_wide(wide);
    const res = if (w.is_zero()) Fp.one else w;
    assert(!res.is_zero());
    assert(res.to_limbs()[3] < (@as(u64, 1) << 63));
    return res;
}

/// Verifies a single Halo 2 proof against `statements` (1..=632 Actions) for `version`.
pub fn verify(
    workspace: *Workspace,
    keys: *const Keys,
    version: Version,
    statements: []const Statement,
    proof: []const u8,
) Error!void {
    // Keep an independent variable-base oracle for verification vectors and tests.
    comptime assert(fixed_offset == 2048);
    comptime assert(coeff_offset == 0);
    return verify_equation(workspace, keys, version, statements, proof, null, null);
}

fn accumulate_proof(
    workspace: *Workspace,
    keys: *const Keys,
    version: Version,
    statements: []const Statement,
    proof: []const u8,
    table: ?*const Table,
    weight: Fp,
    accumulate_ipa: bool,
) Error!void {
    const shape = try validate_inputs(keys, version, statements, proof);
    assert(shape.action_count == statements.len);
    assert(shape.expected_proof_len <= proof.len);
    const before_len = workspace.msm_len;

    // Pre-NU6.2 proofs permit trailing bytes; later versions already enforced exact length.
    var reader = transcript.Reader.init(proof[0..shape.expected_proof_len]) catch {
        return error.InvalidProof;
    };

    reader.common_scalar(keys.representative);
    try absorb_instances(&reader, keys, statements, shape.instance_len, table);

    const commitments = try read_proof_commitments(workspace, &reader, shape.action_count);
    const evals = try read_proof_evaluations(workspace, &reader, shape.action_count);

    const xn = compute_xn(commitments.x);
    const h_eval = try evaluate_quotient(
        workspace.actions[0..shape.action_count],
        &evals,
        &commitments,
        xn,
    );
    const open = try fold_multiopening(
        workspace,
        &reader,
        statements,
        shape.instance_len,
        &commitments,
        &evals,
        h_eval,
        xn,
        weight,
    );
    try fold_ipa(workspace, &reader, open.v, open.x3, weight, accumulate_ipa);

    reader.finish() catch return error.InvalidProof;
    assert(workspace.msm_len == before_len + queries.proof_point_count(shape.action_count));
}

fn verify_equation(
    workspace: *Workspace,
    keys: *const Keys,
    version: Version,
    statements: []const Statement,
    proof: []const u8,
    table: ?*const Table,
    vk_affine: ?*const [vk_affine_count]vesta_fixed.Affine,
) Error!void {
    if (vk_affine) |vka| {
        workspace.reset_affine(vka);
    } else {
        workspace.reset(keys);
    }
    try accumulate_proof(workspace, keys, version, statements, proof, table, Fp.one, false);
    assert(workspace.msm_len > dynamic_offset);
    assert(workspace.msm_len <= max_msm_terms);

    const scalars = workspace.msm_scalars[0..workspace.msm_len];
    const acc = if (table) |bases|
        bases.msm_halo_affine(
            &workspace.msm_scratch,
            scalars[0..fixed_offset],
            workspace.msm_affine[fixed_offset..workspace.msm_len],
            scalars[fixed_offset..],
        ) catch return error.InvalidProof
    else
        vesta.msm(workspace.msm_points[0..workspace.msm_len], scalars) catch
            return error.InvalidProof;
    if (!acc.is_identity()) {
        return error.InvalidProof;
    }
}

fn validate_inputs(
    keys: *const Keys,
    version: Version,
    statements: []const Statement,
    proof: []const u8,
) Error!ValidatedShape {
    if (keys.version != version) {
        return error.KeyVersionMismatch;
    }
    if (statements.len == 0) {
        return error.InvalidActionCount;
    }
    if (statements.len > queries.max_actions) {
        return error.InvalidActionCount;
    }

    const action_count: u32 = @intCast(statements.len);
    const instance_len: u32 = if (version == .post_nu6_3)
        queries.instance_value_count
    else
        queries.legacy_instance_value_count;

    if (version != .post_nu6_3) {
        var a: u32 = 0;
        while (a < action_count) : (a += 1) {
            if (!statements[a][queries.legacy_instance_value_count].is_zero()) {
                return error.InvalidStatement;
            }
        }
    }

    const expected_proof_len: u32 = queries.proof_bytes(action_count);
    if (proof.len < expected_proof_len) {
        return error.InvalidProofLength;
    }
    if (version != .insecure) {
        if (proof.len != expected_proof_len) {
            return error.InvalidProofLength;
        }
    }

    assert(keys.version == version);
    assert(instance_len == 9 or instance_len == 10);
    return .{
        .action_count = action_count,
        .instance_len = instance_len,
        .expected_proof_len = expected_proof_len,
    };
}

fn absorb_instances_table(
    reader: *transcript.Reader,
    keys: *const Keys,
    statements: []const Statement,
    instance_len: u32,
    bases: *const Table,
) Error!void {
    assert(statements.len >= 1);
    assert(instance_len == 9 or instance_len == 10);
    const s0 = statements[0][0];
    const s7 = statements[0][7];
    const s8 = statements[0][8];
    const s9 = if (instance_len == 10) statements[0][9] else Fp.zero;
    var all_shared = true;
    for (statements[1..]) |*st| {
        const st9 = if (instance_len == 10) st[9] else Fp.zero;
        if (!st[0].eql(s0) or !st[7].eql(s7) or !st[8].eql(s8) or !st9.eql(s9)) {
            all_shared = false;
            break;
        }
    }
    if (!all_shared) {
        for (statements) |*statement| {
            const result = bases.msm_instances(statement[0..instance_len]) catch
                return error.InvalidProof;
            reader.common_point(keys.blind.add(result)) catch return error.InvalidProof;
        }
        return;
    }
    const common_base = bases.instances.eval_common(keys.blind, s0, s7, s8, s9);
    var off: usize = 0;
    var chunk_aff: [16]vesta_fixed.Affine = undefined;
    while (off < statements.len) {
        const chunk = @min(statements.len - off, 16);
        bases.instances.msm_batch_shared(
            common_base,
            statements[off..][0..chunk],
            chunk_aff[0..chunk],
        );
        for (chunk_aff[0..chunk]) |pt| {
            if (pt.is_identity()) return error.InvalidProof;
            const xb = pt.x.to_bytes();
            const yb = pt.y.to_bytes();
            absorb_affine_bytes(&reader.transcript, &xb, &yb);
        }
        off += chunk;
    }
}

fn absorb_instances(
    reader: *transcript.Reader,
    keys: *const Keys,
    statements: []const Statement,
    instance_len: u32,
    table: ?*const Table,
) Error!void {
    assert(statements.len >= 1);
    assert(instance_len <= queries.instance_value_count);
    if (table) |bases| {
        return absorb_instances_table(reader, keys, statements, instance_len, bases);
    }

    // Every Action in an Orchard/Ironwood bundle shares slot 0 (anchor); compute it once
    // when identical across statements.
    const first_anchor = statements[0][0];
    var shared_anchor = true;
    var check_idx: u32 = 1;
    while (check_idx < statements.len) : (check_idx += 1) {
        if (!statements[check_idx][0].eql(first_anchor)) {
            shared_anchor = false;
            break;
        }
    }
    const cached_anchor_term: Point = if (shared_anchor)
        keys.instances[0].mul(first_anchor).add(keys.blind)
    else
        Point.identity;

    var a: u32 = 0;
    while (a < statements.len) : (a += 1) {
        var pts: [queries.instance_value_count + 1]Point = undefined;
        var scs: [queries.instance_value_count + 1]Fp = undefined;
        var term_count: u32 = 0;

        const start_slot: u32 = if (shared_anchor) 1 else 0;
        var slot: u32 = start_slot;
        while (slot < instance_len) : (slot += 1) {
            const val = statements[a][slot];
            if (!val.is_zero()) {
                pts[term_count] = keys.instances[slot];
                scs[term_count] = val;
                term_count += 1;
            }
        }
        const base: Point = if (shared_anchor) cached_anchor_term else keys.blind;
        const rest = vesta.msm(pts[0..term_count], scs[0..term_count]) catch {
            return error.InvalidProof;
        };
        const commitment = base.add(rest);
        reader.common_point(commitment) catch return error.InvalidProof;
    }
}

fn read_proof_commitments(
    workspace: *Workspace,
    reader: *transcript.Reader,
    action_count: u32,
) Error!ProofCommitments {
    assert(action_count >= 1);
    assert(action_count <= queries.max_actions);

    var cursor = try workspace.append_points_batch(reader, action_count * queries.advice_columns);
    for (0..action_count) |a| {
        for (0..queries.advice_columns) |col| {
            workspace.actions[a].advice_points[col] = cursor;
            cursor += 1;
        }
    }
    const theta = reader.squeeze_challenge();

    cursor = try workspace.append_points_batch(reader, action_count * queries.lookup_count * 2);
    for (0..action_count) |a| {
        for (0..queries.lookup_count) |l| {
            workspace.actions[a].lookup_pair_points[l][0] = cursor;
            workspace.actions[a].lookup_pair_points[l][1] = cursor + 1;
            cursor += 2;
        }
    }
    const beta = reader.squeeze_challenge();
    const gamma = reader.squeeze_challenge();

    const perm_and_lp = action_count * (queries.permutation_sets + queries.lookup_count) + 1;
    cursor = try workspace.append_points_batch(reader, perm_and_lp);
    for (0..action_count) |a| {
        for (0..queries.permutation_sets) |s| {
            workspace.actions[a].permutation_points[s] = cursor;
            cursor += 1;
        }
    }
    for (0..action_count) |a| {
        for (0..queries.lookup_count) |l| {
            workspace.actions[a].lookup_product_points[l] = cursor;
            cursor += 1;
        }
    }
    const vanishing_point = cursor;
    const y = reader.squeeze_challenge();

    cursor = try workspace.append_points_batch(reader, queries.quotient_pieces);
    var quotient_points: [queries.quotient_pieces]u32 = undefined;
    for (0..queries.quotient_pieces) |p| {
        quotient_points[p] = cursor + @as(u32, @intCast(p));
    }
    const x = reader.squeeze_challenge();

    return .{
        .vanishing_point = vanishing_point,
        .quotient_points = quotient_points,
        .theta = theta,
        .beta = beta,
        .gamma = gamma,
        .y = y,
        .x = x,
    };
}

fn read_proof_evaluations(
    workspace: *Workspace,
    reader: *transcript.Reader,
    action_count: u32,
) Error!ProofEvaluations {
    assert(action_count >= 1);
    assert(action_count <= queries.max_actions);

    var a: u32 = 0;
    while (a < action_count) : (a += 1) {
        workspace.actions[a].instance_eval = try read_scalar_fast(reader);
    }
    a = 0;
    while (a < action_count) : (a += 1) {
        var q: u32 = 0;
        while (q < queries.advice_queries.len) : (q += 1) {
            workspace.actions[a].advice_evals[q] = try read_scalar_fast(reader);
        }
    }

    var evals: ProofEvaluations = undefined;
    var fq: u32 = 0;
    while (fq < queries.fixed_queries.len) : (fq += 1) {
        evals.fixed[fq] = try read_scalar_fast(reader);
    }
    evals.vanishing = try read_scalar_fast(reader);
    var sig: u32 = 0;
    while (sig < queries.permutation_column_count) : (sig += 1) {
        evals.sigma[sig] = try read_scalar_fast(reader);
    }

    a = 0;
    while (a < action_count) : (a += 1) {
        var set: u32 = 0;
        while (set < queries.permutation_sets) : (set += 1) {
            workspace.actions[a].permutation_evals[set][0] = try read_scalar_fast(reader);
            workspace.actions[a].permutation_evals[set][1] = try read_scalar_fast(reader);
            if (set + 1 < queries.permutation_sets) {
                workspace.actions[a].permutation_evals[set][2] = try read_scalar_fast(reader);
            } else {
                workspace.actions[a].permutation_evals[set][2] = Fp.zero;
            }
        }
    }
    a = 0;
    while (a < action_count) : (a += 1) {
        var l: u32 = 0;
        while (l < queries.lookup_count) : (l += 1) {
            var slot: u32 = 0;
            while (slot < 5) : (slot += 1) {
                workspace.actions[a].lookup_evals[l][slot] = try read_scalar_fast(reader);
            }
        }
    }
    return evals;
}

fn compute_xn(x: Fp) Fp {
    var acc: Fp = x;
    var sq: u32 = 0;
    while (sq < queries.k) : (sq += 1) {
        acc = acc.square();
    }
    assert(sq == queries.k);
    if (x.is_zero()) assert(acc.is_zero());
    return acc;
}

fn evaluate_quotient(
    actions: []const ActionData,
    evals: *const ProofEvaluations,
    ch: *const ProofCommitments,
    xn: Fp,
) Error!Fp {
    assert(actions.len >= 1);
    assert(actions.len <= queries.max_actions);

    const lagrange_count: u32 = queries.blinding_factors + 2;
    var roots: [lagrange_count]Fp = undefined;
    var denoms: [lagrange_count]Fp = undefined;
    var scratch: [lagrange_count]Fp = undefined;

    roots[0] = Fp.one;
    var i: u32 = 1;
    while (i < lagrange_count) : (i += 1) {
        roots[i] = roots[i - 1].mul(queries.omega_inv);
    }
    i = 0;
    while (i < lagrange_count) : (i += 1) {
        denoms[i] = ch.x.sub(roots[i]);
    }
    opening.batch_invert(&denoms, &scratch) catch return error.InvalidProof;

    const scale: Fp = xn.sub(Fp.one).mul(queries.n_inv);
    var lagrange: [lagrange_count]Fp = undefined;
    i = 0;
    while (i < lagrange_count) : (i += 1) {
        lagrange[i] = roots[i].mul(scale).mul(denoms[i]);
    }
    const l0: Fp = lagrange[0];
    const last: Fp = lagrange[queries.blinding_factors + 1];
    var inactive: Fp = Fp.zero;
    i = 1;
    while (i < lagrange_count) : (i += 1) {
        inactive = inactive.add(lagrange[i]);
    }
    const active: Fp = Fp.one.sub(inactive);

    const pre = fast_gates.Precomputed.init(&evals.fixed, ch.y, ch.theta);
    var fold: Fp = Fp.zero;
    var a: u32 = 0;
    while (a < actions.len) : (a += 1) {
        fold = fold_action_constraints(&actions[a], evals, &pre, ch, l0, last, active, fold);
    }
    const inv_vanishing = xn.sub(Fp.one).invert() orelse return error.InvalidProof;
    return fold.mul(inv_vanishing);
}

fn fold_action_constraints(
    action: *const ActionData,
    evals: *const ProofEvaluations,
    pre: *const fast_gates.Precomputed,
    ch: *const ProofCommitments,
    l0: Fp,
    last: Fp,
    active: Fp,
    initial_fold: Fp,
) Fp {
    // 1. Custom gate constraints in query order (fused with precomputed selectors).
    var fold: Fp = pre.fold_gates(&action.advice_evals, initial_fold);

    // 2. Permutation boundary and chaining constraints.
    fold = fold.mul(ch.y).add(l0.mul(Fp.one.sub(action.permutation_evals[0][0])));
    const last_z = action.permutation_evals[queries.permutation_sets - 1][0];
    fold = fold.mul(ch.y).add(last.mul(last_z.square().sub(last_z)));
    var set: u32 = 1;
    while (set < queries.permutation_sets) : (set += 1) {
        const diff = action.permutation_evals[set][0].sub(action.permutation_evals[set - 1][2]);
        fold = fold.mul(ch.y).add(l0.mul(diff));
    }

    // 3. Permutation product constraints across the three column chunks.
    fold = fold_permutation_products(action, evals, ch, active, fold);

    // 4. Lookup constraints (3 lookup arguments, 5 constraints each).
    var l: u32 = 0;
    while (l < queries.lookup_count) : (l += 1) {
        const compressed = pre.lookup(&action.advice_evals, l);
        const z = action.lookup_evals[l][0];
        const z_next = action.lookup_evals[l][1];
        const input = action.lookup_evals[l][2];
        const input_prev = action.lookup_evals[l][3];
        const table = action.lookup_evals[l][4];

        fold = fold.mul(ch.y).add(l0.mul(Fp.one.sub(z)));
        fold = fold.mul(ch.y).add(last.mul(z.square().sub(z)));
        const lhs = z_next.mul(input.add(ch.beta)).mul(table.add(ch.gamma));
        const rhs = z.mul(compressed[0].add(ch.beta)).mul(compressed[1].add(ch.gamma));
        fold = fold.mul(ch.y).add(active.mul(lhs.sub(rhs)));
        fold = fold.mul(ch.y).add(l0.mul(input.sub(table)));
        fold = fold.mul(ch.y).add(active.mul(input.sub(table)).mul(input.sub(input_prev)));
    }
    assert(l == queries.lookup_count);
    return fold;
}

fn fold_permutation_products(
    action: *const ActionData,
    evals: *const ProofEvaluations,
    ch: *const ProofCommitments,
    active: Fp,
    initial_fold: Fp,
) Fp {
    var fold: Fp = initial_fold;
    var delta_cur: Fp = ch.beta.mul(ch.x);
    var col_cursor: u32 = 0;
    var set: u32 = 0;
    while (set < queries.permutation_sets) : (set += 1) {
        const chunk_end: u32 = @min(
            col_cursor + queries.permutation_chunk_len,
            queries.permutation_column_count,
        );
        var left: Fp = action.permutation_evals[set][1];
        var right: Fp = action.permutation_evals[set][0];
        while (col_cursor < chunk_end) : (col_cursor += 1) {
            const col = queries.permutation_columns[col_cursor];
            const col_eval: Fp = switch (col.kind) {
                .instance => action.instance_eval,
                .advice => action.advice_evals[queries.advice_query_index(col.index, 0)],
                .fixed => evals.fixed[queries.fixed_query_index(col.index)],
            };
            left = left.mul(col_eval.add(ch.beta.mul(evals.sigma[col_cursor])).add(ch.gamma));
            right = right.mul(col_eval.add(delta_cur).add(ch.gamma));
            delta_cur = delta_cur.mul(queries.delta);
        }
        fold = fold.mul(ch.y).add(active.mul(left.sub(right)));
    }
    assert(set == queries.permutation_sets);
    assert(col_cursor == queries.permutation_column_count);
    return fold;
}

fn fold_multiopening(
    workspace: *Workspace,
    reader: *transcript.Reader,
    statements: []const Statement,
    instance_len: u32,
    ch: *const ProofCommitments,
    evals: *const ProofEvaluations,
    h_eval: Fp,
    xn: Fp,
    weight: Fp,
) Error!OpeningResult {
    const x1 = reader.squeeze_challenge();
    const x2 = reader.squeeze_challenge();
    const q_prime_slot = try workspace.append_point(reader);
    const x3 = reader.squeeze_challenge();

    var u: [queries.point_sets]Fp = undefined;
    var ui: u32 = 0;
    while (ui < queries.point_sets) : (ui += 1) {
        u[ui] = try read_scalar_fast(reader);
    }
    const x4 = reader.squeeze_challenge();

    if (ch.x.is_zero()) {
        return error.InvalidProof;
    }
    const points = opening.compute_opening_points(ch.x);
    var eval_sets =
        [_][opening.opening_points]Fp{[_]Fp{Fp.zero} ** opening.opening_points} **
        queries.point_sets;

    var group_weight: Fp = weight;
    var g_rev: u32 = queries.point_sets;
    while (g_rev > 0) {
        g_rev -= 1;
        fold_opening_group(
            workspace,
            &opening.opening_groups[g_rev],
            statements,
            instance_len,
            ch,
            evals,
            h_eval,
            xn,
            x1,
            group_weight,
            &eval_sets[g_rev],
        );
        group_weight = group_weight.mul(x4);
    }
    workspace.add_scalar(q_prime_slot, group_weight);

    var v = opening.multiopen_evaluation(&points, &eval_sets, &u, x2, x3) catch {
        return error.InvalidProof;
    };
    ui = 0;
    while (ui < queries.point_sets) : (ui += 1) {
        v = v.mul(x4).add(u[ui]);
    }
    assert(g_rev == 0);
    assert(ui == queries.point_sets);
    return .{ .v = v, .x3 = x3 };
}

fn fold_opening_group(
    workspace: *Workspace,
    group: *const opening.OpeningGroup,
    statements: []const Statement,
    instance_len: u32,
    ch: *const ProofCommitments,
    evals: *const ProofEvaluations,
    h_eval: Fp,
    xn: Fp,
    x1: Fp,
    group_weight: Fp,
    eval_set_out: *[opening.opening_points]Fp,
) void {
    const pt_ids = group.points_slice();
    const fixed_polys = group.fixed_slice();
    const action_polys = group.per_action_slice();
    assert(pt_ids.len >= 1);

    var power: Fp = Fp.one;
    var f_rev: u32 = @intCast(fixed_polys.len);
    while (f_rev > 0) {
        f_rev -= 1;
        const coeff = power.mul(group_weight);
        const eval = fold_fixed_polynomial(
            workspace,
            fixed_polys[f_rev],
            ch,
            evals,
            h_eval,
            xn,
            coeff,
        );
        for (pt_ids) |pt| {
            eval_set_out[pt] = eval_set_out[pt].add(power.mul(eval));
        }
        power = power.mul(x1);
    }

    var a_rev: u32 = @intCast(statements.len);
    while (a_rev > 0) {
        a_rev -= 1;
        const action = &workspace.actions[a_rev];
        var p_rev: u32 = @intCast(action_polys.len);
        while (p_rev > 0) {
            p_rev -= 1;
            const poly = action_polys[p_rev];
            const coeff = power.mul(group_weight);
            fold_action_commitment(
                workspace,
                action,
                &statements[a_rev],
                instance_len,
                poly,
                coeff,
            );
            for (pt_ids) |pt| {
                const eval = action_evaluation(action, poly, opening.opening_rotations[pt]);
                eval_set_out[pt] = eval_set_out[pt].add(power.mul(eval));
            }
            power = power.mul(x1);
        }
    }
    assert(f_rev == 0);
    assert(a_rev == 0);
}

fn fold_fixed_polynomial(
    workspace: *Workspace,
    poly: opening.FixedPolynomial,
    ch: *const ProofCommitments,
    evals: *const ProofEvaluations,
    h_eval: Fp,
    xn: Fp,
    coeff: Fp,
) Fp {
    assert(workspace.msm_len >= dynamic_offset);
    assert(workspace.msm_len <= max_msm_terms);
    switch (poly) {
        .fixed => |col| {
            workspace.add_scalar(fixed_offset + col, coeff);
            return evals.fixed[queries.fixed_query_index(col)];
        },
        .sigma => |col| {
            workspace.add_scalar(sigma_offset + col, coeff);
            return evals.sigma[col];
        },
        .quotient => {
            var piece_coeff = coeff;
            var p: u32 = 0;
            while (p < queries.quotient_pieces) : (p += 1) {
                workspace.add_scalar(ch.quotient_points[p], piece_coeff);
                piece_coeff = piece_coeff.mul(xn);
            }
            return h_eval;
        },
        .vanishing => {
            workspace.add_scalar(ch.vanishing_point, coeff);
            return evals.vanishing;
        },
    }
}

fn fold_action_commitment(
    workspace: *Workspace,
    action: *const ActionData,
    statement: *const Statement,
    instance_len: u32,
    poly: opening.ActionPolynomial,
    coeff: Fp,
) void {
    assert(instance_len <= queries.instance_value_count);
    assert(workspace.msm_len <= max_msm_terms);
    switch (poly) {
        .instance => {
            var j: u32 = 0;
            while (j < instance_len) : (j += 1) {
                workspace.add_scalar(instance_offset + j, coeff.mul(statement[j]));
            }
            // Instance commitments carry default Halo 2 blind = 1.
            workspace.add_scalar(blind_slot, coeff);
        },
        .advice => |col| workspace.add_scalar(action.advice_points[col], coeff),
        .permutation => |set| workspace.add_scalar(action.permutation_points[set], coeff),
        .lookup_product => |l| workspace.add_scalar(action.lookup_product_points[l], coeff),
        .lookup_input => |l| workspace.add_scalar(action.lookup_pair_points[l][0], coeff),
        .lookup_table => |l| workspace.add_scalar(action.lookup_pair_points[l][1], coeff),
    }
}

fn action_evaluation(
    action: *const ActionData,
    poly: opening.ActionPolynomial,
    rotation: i32,
) Fp {
    switch (poly) {
        .instance => {
            assert(rotation == 0);
            assert(queries.instance_queries[0].rotation == 0);
            return action.instance_eval;
        },
        .advice => |col| {
            const q = queries.advice_query_index(col, rotation);
            assert(q < queries.advice_queries.len);
            return action.advice_evals[q];
        },
        .permutation => |set| {
            assert(set < queries.permutation_sets);
            if (rotation == 0) return action.permutation_evals[set][0];
            if (rotation == 1) return action.permutation_evals[set][1];
            assert(rotation == queries.last_rotation);
            assert(set + 1 < queries.permutation_sets);
            return action.permutation_evals[set][2];
        },
        .lookup_product => |l| {
            assert(l < queries.lookup_count);
            assert(rotation == 0 or rotation == 1);
            return action.lookup_evals[l][if (rotation == 0) 0 else 1];
        },
        .lookup_input => |l| {
            assert(l < queries.lookup_count);
            assert(rotation == 0 or rotation == -1);
            return action.lookup_evals[l][if (rotation == 0) 2 else 3];
        },
        .lookup_table => |l| {
            assert(l < queries.lookup_count);
            assert(rotation == 0);
            return action.lookup_evals[l][4];
        },
    }
}

fn fold_ipa(
    workspace: *Workspace,
    reader: *transcript.Reader,
    v: Fp,
    x3: Fp,
    weight: Fp,
    accumulate: bool,
) Error!void {
    const s_slot = try workspace.append_point(reader);
    const xi = reader.squeeze_challenge();
    workspace.add_scalar(s_slot, xi.mul(weight));
    const z = reader.squeeze_challenge();

    var rounds_l: [queries.k]u32 = undefined;
    var rounds_r: [queries.k]u32 = undefined;
    var u: [queries.k]Fp = undefined;
    var r: u32 = 0;
    while (r < queries.k) : (r += 1) {
        rounds_l[r] = try workspace.append_point(reader);
        rounds_r[r] = try workspace.append_point(reader);
        u[r] = reader.squeeze_challenge();
    }

    const c = try read_scalar_fast(reader);
    const f = try read_scalar_fast(reader);

    var u_inv: [queries.k]Fp = u;
    var inv_scratch: [queries.k]Fp = undefined;
    opening.batch_invert(&u_inv, &inv_scratch) catch return error.InvalidProof;

    r = 0;
    while (r < queries.k) : (r += 1) {
        workspace.add_scalar(rounds_l[r], u_inv[r].mul(weight));
        workspace.add_scalar(rounds_r[r], u[r].mul(weight));
    }

    const dst: *[queries.n]Fp = if (accumulate)
        &workspace.ipa_scratch
    else
        workspace.msm_scalars[0..queries.n];
    dst[0] = c.neg().mul(weight);
    var b: Fp = Fp.one;
    var x_power: Fp = x3;
    var half_len: u32 = 1;
    var rev: u32 = queries.k;
    while (rev > 0) {
        rev -= 1;
        const challenge: Fp = u[rev];
        b = b.mul(Fp.one.add(challenge.mul(x_power)));
        x_power = x_power.square();
        for (0..half_len) |idx| dst[half_len + idx] = dst[idx].mul(challenge);
        half_len *= 2;
    }
    assert(half_len == queries.n);
    const sc = &workspace.msm_scalars;
    if (accumulate) {
        for (0..queries.n) |idx| sc[idx] = sc[idx].add(dst[idx]);
    }
    sc[0] = sc[0].sub(v.mul(weight));
    sc[ipa_slot] = sc[ipa_slot].sub(c.mul(b).mul(z).mul(weight));
    sc[blind_slot] = sc[blind_slot].sub(f.mul(weight));
    assert(!weight.is_zero());
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

const fixture_insecure_2 = @embedFile("../../testdata/halo2/halo-proof-insecure-2.bin");
const fixture_post_1 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-1.bin");
const fixture_post_2 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-2.bin");
const fixture_post_restricted_2 = @embedFile(
    "../../testdata/halo2/halo-proof-post-nu6-3-restricted-2.bin",
);
const fixture_post_4 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-4.bin");

const TestBuffers = struct {
    var workspace: Workspace = undefined;
    var keys: Keys = undefined;
    var statements: [queries.max_actions + 1]Statement = undefined;
    var proof_copy: [16_384]u8 = undefined;
};

const ParsedFixture = struct {
    version: Version,
    action_count: u32,
    proof: []const u8,
};

fn test_parse_fixture(blob: []const u8, statements_out: []Statement) ParsedFixture {
    assert(blob.len >= 12);
    assert(std.mem.eql(u8, blob[0..8], "HALO0001"));
    const version: Version = switch (blob[8]) {
        0 => .insecure,
        1 => .fixed,
        2 => .post_nu6_3,
        else => unreachable,
    };
    assert(blob[9] == 0);
    const action_count: u32 = std.mem.readInt(u16, blob[10..12], .little);
    assert(action_count >= 1);
    assert(action_count <= statements_out.len);

    const stmt_bytes: u32 = action_count * queries.instance_value_count * 32;
    const proof_start: u32 = 12 + stmt_bytes;
    const expected_proof: u32 = queries.proof_bytes(action_count);
    assert(blob.len == proof_start + expected_proof);

    var a: u32 = 0;
    while (a < action_count) : (a += 1) {
        var slot: u32 = 0;
        while (slot < queries.instance_value_count) : (slot += 1) {
            const off: u32 = 12 + (a * queries.instance_value_count + slot) * 32;
            statements_out[a][slot] = Fp.from_bytes(blob[off..][0..32].*) catch unreachable;
        }
    }
    return .{
        .version = version,
        .action_count = action_count,
        .proof = blob[proof_start..],
    };
}

test "real mainnet insecure, nu6.3, restricted, and nu7 proofs verify" {
    const blobs = [_][]const u8{
        fixture_insecure_2,
        fixture_post_1,
        fixture_post_2,
        fixture_post_restricted_2,
        fixture_post_4,
    };

    var idx: u32 = 0;
    while (idx < blobs.len) : (idx += 1) {
        const parsed = test_parse_fixture(blobs[idx], &TestBuffers.statements);
        try TestBuffers.keys.init(parsed.version);
        const stmts = TestBuffers.statements[0..parsed.action_count];
        try verify(&TestBuffers.workspace, &TestBuffers.keys, parsed.version, stmts, parsed.proof);
    }
}

test "wrong key version, empty/excess actions, and historical flag rejection" {
    const parsed = test_parse_fixture(fixture_post_1, &TestBuffers.statements);
    try TestBuffers.keys.init(.post_nu6_3);
    const stmts = TestBuffers.statements[0..parsed.action_count];

    try testing.expectError(
        Error.KeyVersionMismatch,
        verify(&TestBuffers.workspace, &TestBuffers.keys, .fixed, stmts, parsed.proof),
    );
    try testing.expectError(
        Error.InvalidActionCount,
        verify(&TestBuffers.workspace, &TestBuffers.keys, .post_nu6_3, stmts[0..0], parsed.proof),
    );
    try testing.expectError(
        Error.InvalidProofLength,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .post_nu6_3,
            stmts,
            parsed.proof[0 .. parsed.proof.len - 1],
        ),
    );

    // Trailing byte must be rejected for post_nu6_3 and fixed, but allowed for insecure.
    const plen: u32 = @intCast(parsed.proof.len);
    @memcpy(TestBuffers.proof_copy[0..plen], parsed.proof);
    TestBuffers.proof_copy[plen] = 0x5a;
    try testing.expectError(
        Error.InvalidProofLength,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .post_nu6_3,
            stmts,
            TestBuffers.proof_copy[0 .. plen + 1],
        ),
    );

    // Historical insecure proof accepts trailing bytes and rejects non-zero slot 9.
    const ins = test_parse_fixture(fixture_insecure_2, &TestBuffers.statements);
    try TestBuffers.keys.init(.insecure);
    const ins_len: u32 = @intCast(ins.proof.len);
    @memcpy(TestBuffers.proof_copy[0..ins_len], ins.proof);
    TestBuffers.proof_copy[ins_len] = 0xa5;
    try verify(
        &TestBuffers.workspace,
        &TestBuffers.keys,
        .insecure,
        TestBuffers.statements[0..ins.action_count],
        TestBuffers.proof_copy[0 .. ins_len + 1],
    );

    TestBuffers.statements[0][9] = Fp.one;
    try testing.expectError(
        Error.InvalidStatement,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .insecure,
            TestBuffers.statements[0..ins.action_count],
            ins.proof,
        ),
    );
}

test "mutated proofs fail closed" {
    const parsed = test_parse_fixture(fixture_post_2, &TestBuffers.statements);
    try TestBuffers.keys.init(.post_nu6_3);
    const stmts = TestBuffers.statements[0..parsed.action_count];
    const plen: u32 = @intCast(parsed.proof.len);

    // 1. Mutating final IPA blind scalar `f` keeps encoding canonical but breaks equation.
    @memcpy(TestBuffers.proof_copy[0..plen], parsed.proof);
    const last_f = try Fp.from_bytes(TestBuffers.proof_copy[plen - 32 .. plen][0..32].*);
    @memcpy(TestBuffers.proof_copy[plen - 32 .. plen], &last_f.add(Fp.one).to_bytes());
    try testing.expectError(
        Error.InvalidProof,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .post_nu6_3,
            stmts,
            TestBuffers.proof_copy[0..plen],
        ),
    );

    // 2. Replacing first commitment with identity (all-zero) or invalid 0xff fails closed.
    @memcpy(TestBuffers.proof_copy[0..plen], parsed.proof);
    @memset(TestBuffers.proof_copy[0..32], 0x00);
    try testing.expectError(
        Error.InvalidProof,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .post_nu6_3,
            stmts,
            TestBuffers.proof_copy[0..plen],
        ),
    );
    @memset(TestBuffers.proof_copy[0..32], 0xff);
    try testing.expectError(
        Error.InvalidProof,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .post_nu6_3,
            stmts,
            TestBuffers.proof_copy[0..plen],
        ),
    );
}

test "mutated statements, action swaps, and cross-version proofs fail closed" {
    const parsed = test_parse_fixture(fixture_post_2, &TestBuffers.statements);
    try TestBuffers.keys.init(.post_nu6_3);
    const stmts = TestBuffers.statements[0..parsed.action_count];

    const test_slots = [_]u32{ 0, 3, 6, 7, 8, 9 };
    for (test_slots) |slot| {
        const saved = stmts[0][slot];
        stmts[0][slot] = if (slot >= 7) Fp.one.sub(saved) else saved.add(Fp.one);
        try testing.expectError(
            Error.InvalidProof,
            verify(&TestBuffers.workspace, &TestBuffers.keys, .post_nu6_3, stmts, parsed.proof),
        );
        stmts[0][slot] = saved;
    }

    const tmp_stmt = stmts[0];
    stmts[0] = stmts[1];
    stmts[1] = tmp_stmt;
    try testing.expectError(
        Error.InvalidProof,
        verify(&TestBuffers.workspace, &TestBuffers.keys, .post_nu6_3, stmts, parsed.proof),
    );

    // Verifying a post_nu6_3 proof with fixed keys fails algebraically.
    const p1 = test_parse_fixture(fixture_post_1, &TestBuffers.statements);
    try TestBuffers.keys.init(.fixed);
    try testing.expectError(
        Error.InvalidProof,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .fixed,
            TestBuffers.statements[0..p1.action_count],
            p1.proof,
        ),
    );
}

test "fixed version strict rules and excess action count fail closed" {
    const p1 = test_parse_fixture(fixture_post_1, &TestBuffers.statements);
    try TestBuffers.keys.init(.fixed);
    const plen: u32 = @intCast(p1.proof.len);
    @memcpy(TestBuffers.proof_copy[0..plen], p1.proof);
    TestBuffers.proof_copy[plen] = 0x00;

    // Fixed version rejects trailing bytes, non-zero slot 9, and >632 actions.
    try testing.expectError(
        Error.InvalidProofLength,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .fixed,
            TestBuffers.statements[0..1],
            TestBuffers.proof_copy[0 .. plen + 1],
        ),
    );
    TestBuffers.statements[0][9] = Fp.one;
    try testing.expectError(
        Error.InvalidStatement,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .fixed,
            TestBuffers.statements[0..1],
            p1.proof,
        ),
    );
    TestBuffers.statements[0][9] = Fp.zero;
    try testing.expectError(
        Error.InvalidActionCount,
        verify(
            &TestBuffers.workspace,
            &TestBuffers.keys,
            .fixed,
            &TestBuffers.statements,
            p1.proof,
        ),
    );
}

test "seeded single-bit corruptions across proof fail closed and workspace reuses cleanly" {
    const p1 = test_parse_fixture(fixture_post_1, &TestBuffers.statements);
    const plen: u32 = @intCast(p1.proof.len);
    try TestBuffers.keys.init(.post_nu6_3);
    var prng = std.Random.DefaultPrng.init(0x4861_6c6f_4675_7a7a);
    const rng = prng.random();
    var trial: u32 = 0;
    while (trial < 16) : (trial += 1) {
        @memcpy(TestBuffers.proof_copy[0..plen], p1.proof);
        const byte_off: u32 = (trial * (plen / 16) + rng.uintLessThan(u32, plen / 16)) % plen;
        const bit_mask: u8 = @as(u8, 1) << @intCast(rng.uintLessThan(u8, 8));
        TestBuffers.proof_copy[byte_off] ^= bit_mask;
        try testing.expectError(
            Error.InvalidProof,
            verify(
                &TestBuffers.workspace,
                &TestBuffers.keys,
                .post_nu6_3,
                TestBuffers.statements[0..1],
                TestBuffers.proof_copy[0..plen],
            ),
        );
    }

    // Reusing the same Workspace after failures still verifies the valid proof cleanly.
    try verify(
        &TestBuffers.workspace,
        &TestBuffers.keys,
        .post_nu6_3,
        TestBuffers.statements[0..1],
        p1.proof,
    );
}

test "historical Halo statement capacity follows the block byte limit" {
    const buf = try testing.allocator.alloc(u8, queries.proof_bytes(queries.max_actions));
    defer testing.allocator.free(buf);
    try TestBuffers.keys.init(.insecure);
    @memset(&TestBuffers.statements, @splat(Fp.zero));
    const key = &TestBuffers.keys;
    for ([_]u32{ 330, 331, 526, 632 }) |n| {
        const statements = TestBuffers.statements[0..n];
        const proof = buf[0..queries.proof_bytes(n)];
        const shape = try validate_inputs(key, .insecure, statements, proof);
        try testing.expectEqual(n, shape.action_count);
        try testing.expectEqual(proof.len, shape.expected_proof_len);
    }
    try testing.expectError(
        error.InvalidActionCount,
        validate_inputs(key, .insecure, &TestBuffers.statements, buf),
    );
}

test "randomized cross-bundle check_batch verifies valid batches and fails closed on any tamper" {
    const verifier = try testing.allocator.create(Verifier);
    defer testing.allocator.destroy(verifier);
    verifier.init();

    var s1: [1]Statement = undefined;
    var s2: [2]Statement = undefined;
    var s3: [2]Statement = undefined;
    var s4: [4]Statement = undefined;
    const p1 = test_parse_fixture(fixture_post_1, &s1);
    const p2 = test_parse_fixture(fixture_post_2, &s2);
    const p3 = test_parse_fixture(fixture_post_restricted_2, &s3);
    const p4 = test_parse_fixture(fixture_post_4, &s4);

    var prng = std.Random.DefaultPrng.init(0x4861_6c6f_4261_7463);
    const rng = prng.random();

    const valid_items = [_]BatchItem{
        .{ .statements = &s1, .proof = p1.proof },
        .{ .statements = &s2, .proof = p2.proof },
        .{ .statements = &s3, .proof = p3.proof },
        .{ .statements = &s4, .proof = p4.proof },
    };
    try verifier.check_batch(.post_nu6_3, &valid_items, rng);

    // Empty batch fails closed.
    try testing.expectError(
        Error.InvalidActionCount,
        verifier.check_batch(.post_nu6_3, &.{}, rng),
    );

    // Single-bit proof tamper in middle item fails closed.
    const plen = p3.proof.len;
    @memcpy(TestBuffers.proof_copy[0..plen], p3.proof);
    TestBuffers.proof_copy[plen - 17] ^= 0x04;
    var bad_proof_items = valid_items;
    bad_proof_items[2].proof = TestBuffers.proof_copy[0..plen];
    try testing.expectError(
        Error.InvalidProof,
        verifier.check_batch(.post_nu6_3, &bad_proof_items, rng),
    );

    // Statement tamper in last item fails closed.
    var bad_s4 = s4;
    bad_s4[3][6] = bad_s4[3][6].add(Fp.one);
    var bad_stmt_items = valid_items;
    bad_stmt_items[3].statements = &bad_s4;
    try testing.expectError(
        Error.InvalidProof,
        verifier.check_batch(.post_nu6_3, &bad_stmt_items, rng),
    );

    // Verifier recovers cleanly after batch failures.
    try verifier.check_batch(.post_nu6_3, &valid_items, rng);
}

test {
    _ = fast_gates;
}
