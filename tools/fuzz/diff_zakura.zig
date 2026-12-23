//! Differential consensus fuzzer: Ziggura vs sibling Rust Zakura (strictly read-only).
//! Replaces `tools/fuzz/diff_zakura.py` with zero Python dependencies.
//!
//! Cleanly skips (exit 0) when `../zakura` is absent unless `--require-zakura` is passed.
const std = @import("std");
const assert = std.debug.assert;
const print = std.debug.print;
const p = std.posix;

const mainnet_header_bytes: usize = 1487;
const max_block_bytes: usize = 2_000_000;

const CorpusBlock = struct {
    name: []u8,
    height: u32,
    raw: []u8,
};

const Case = struct {
    id: u32,
    height: u32,
    label: []u8,
    path: []u8,
};

const Verdict = struct {
    accepted: bool,
    hash: [64]u8 = @splat('0'),
    tx_count: u32 = 0,
    crashed: bool = false,
};

const Config = struct {
    seed: u64 = 1,
    mutations: u32 = 200,
    require_zakura: bool = false,
    bin: ?[]const u8 = null,
    zakura: ?[]const u8 = null,
};

fn parse_args(alloc: std.mem.Allocator) !Config {
    var cfg = Config{};
    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.skip();
    var seen: u32 = 0;
    while (args.next()) |arg| : (seen += 1) {
        if (seen >= 32) return error.InvalidArguments;
        if (std.mem.eql(u8, arg, "--seed")) {
            cfg.seed = try std.fmt.parseUnsigned(u64, args.next() orelse return error.InvalidArguments, 10);
        } else if (std.mem.eql(u8, arg, "--mutations")) {
            cfg.mutations = try std.fmt.parseUnsigned(u32, args.next() orelse return error.InvalidArguments, 10);
        } else if (std.mem.eql(u8, arg, "--require-zakura")) {
            cfg.require_zakura = true;
        } else if (std.mem.eql(u8, arg, "--bin")) {
            cfg.bin = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--zakura")) {
            cfg.zakura = args.next() orelse return error.InvalidArguments;
        } else return error.InvalidArguments;
    }
    return cfg;
}

fn file_exists(path: []const u8) bool {
    std.fs.cwd().access(path, .{}) catch return false;
    return true;
}

fn find_zakura(alloc: std.mem.Allocator, explicit: ?[]const u8) !?[]u8 {
    const candidates = if (explicit) |e|
        &[_][]const u8{e}
    else
        &[_][]const u8{ "../zakura", "/home/ryqford/dev/zcash/zakura" };
    for (candidates) |cand| {
        const probe = try std.fs.path.join(alloc, &.{ cand, "crates/zakura-chain/Cargo.toml" });
        defer alloc.free(probe);
        if (file_exists(probe)) {
            return try std.fs.cwd().realpathAlloc(alloc, cand);
        }
    }
    return null;
}

fn ensure_ziggura_bin(alloc: std.mem.Allocator, explicit: ?[]const u8) ![]u8 {
    if (explicit) |b| return try alloc.dupe(u8, b);
    for ([_][]const u8{ ".lab/check-release/bin/ziggura", "zig-out/bin/ziggura" }) |cand| {
        if (file_exists(cand)) return try alloc.dupe(u8, cand);
    }
    var child = std.process.Child.init(
        &.{ "tools/zig", "build", "-p", ".lab/diff-ziggura", "-Doptimize=ReleaseSafe", "-j4" },
        alloc,
    );
    const term = try child.spawnAndWait();
    switch (term) {
        .Exited => |code| if (code != 0) return error.BuildFailed,
        else => return error.BuildFailed,
    }
    return try alloc.dupe(u8, ".lab/diff-ziggura/bin/ziggura");
}

fn build_oracle(alloc: std.mem.Allocator, zakura_repo: []const u8) ![]u8 {
    try std.fs.cwd().makePath(".lab/diff-oracle/src");
    try std.fs.cwd().makePath(".lab/diff-target");
    const toml = try std.fmt.allocPrint(
        alloc,
        "[workspace]\n\n[package]\nname = \"zakura-diff-oracle\"\nversion = \"0.1.0\"\n" ++
            "edition = \"2021\"\n\n[dependencies]\n" ++
            "chrono = {{ version = \"0.4\", default-features = false, features = [\"std\"] }}\n" ++
            "zakura-chain = {{ path = \"{s}/crates/zakura-chain\" }}\n" ++
            "zakura-header-chain = {{ path = \"{s}/crates/zakura-header-chain\" }}\n",
        .{ zakura_repo, zakura_repo },
    );
    defer alloc.free(toml);
    try std.fs.cwd().writeFile(.{ .sub_path = ".lab/diff-oracle/Cargo.toml", .data = toml });
    const rs = try std.fs.cwd().readFileAlloc(alloc, "tools/fuzz/zakura_oracle.rs", 2 * 1024 * 1024);
    defer alloc.free(rs);
    try std.fs.cwd().writeFile(.{ .sub_path = ".lab/diff-oracle/src/main.rs", .data = rs });

    const lock_src = try std.fs.path.join(alloc, &.{ zakura_repo, "Cargo.lock" });
    defer alloc.free(lock_src);
    if (file_exists(lock_src) and !file_exists(".lab/diff-oracle/Cargo.lock")) {
        const lock_data = try std.fs.cwd().readFileAlloc(alloc, lock_src, 16 * 1024 * 1024);
        defer alloc.free(lock_data);
        try std.fs.cwd().writeFile(.{ .sub_path = ".lab/diff-oracle/Cargo.lock", .data = lock_data });
    }

    var env = try std.process.getEnvMap(alloc);
    defer env.deinit();
    const abs_target = try std.fs.cwd().realpathAlloc(alloc, ".lab/diff-target");
    defer alloc.free(abs_target);
    try env.put("CARGO_TARGET_DIR", abs_target);
    try restore_developer_dir(&env);

    var child = std.process.Child.init(
        &.{ "cargo", "build", "--release", "--offline", "--manifest-path", ".lab/diff-oracle/Cargo.toml" },
        alloc,
    );
    child.env_map = &env;
    const term = try child.spawnAndWait();
    switch (term) {
        .Exited => |code| if (code != 0) return error.OracleBuildFailed,
        else => return error.OracleBuildFailed,
    }
    return try alloc.dupe(u8, ".lab/diff-target/release/zakura-diff-oracle");
}

/// `tools/zig` can hide the macOS SDK from Zig. Cargo links with Apple's `cc`, which needs it.
fn restore_developer_dir(env: *std.process.EnvMap) !void {
    const saved = env.get("ZIGGURA_DEVELOPER_DIR") orelse return;
    if (saved.len > 0) {
        try env.put("DEVELOPER_DIR", saved);
        assert(env.get("DEVELOPER_DIR").?.len > 0);
    } else {
        env.remove("DEVELOPER_DIR");
        assert(env.get("DEVELOPER_DIR") == null);
    }
}

fn load_corpus(alloc: std.mem.Allocator) !std.ArrayList(CorpusBlock) {
    var out: std.ArrayList(CorpusBlock) = .empty;
    // Load representative blocks from fixtures/main-400.bin.
    const raw400 = try std.fs.cwd().readFileAlloc(alloc, "fixtures/main-400.bin", 32 * 1024 * 1024);
    defer alloc.free(raw400);
    const pinned = [_]u32{ 1, 2, 16, 17, 127, 128, 129, 256, 384, 396, 397, 400 };
    var pos: usize = 0;
    var h: u32 = 1;
    while (pos < raw400.len) : (h += 1) {
        const len = std.mem.readInt(u32, raw400[pos..][0..4], .little);
        pos += 4;
        const body = raw400[pos .. pos + len];
        pos += len;
        for (pinned) |want| {
            if (h == want) {
                try out.append(alloc, .{
                    .name = try std.fmt.allocPrint(alloc, "main400-h{d}", .{h}),
                    .height = h,
                    .raw = try alloc.dupe(u8, body),
                });
                break;
            }
        }
    }
    // Load src/testdata/mainnet/main-*.bin.
    var td = try std.fs.cwd().openDir("src/testdata/mainnet", .{ .iterate = true });
    defer td.close();
    var it = td.iterate();
    while (try it.next()) |ent| {
        if (ent.kind != .file) continue;
        if (!std.mem.startsWith(u8, ent.name, "main-") or !std.mem.endsWith(u8, ent.name, ".bin")) {
            continue;
        }
        const num_s = ent.name[5 .. ent.name.len - 4];
        const height = std.fmt.parseUnsigned(u32, num_s, 10) catch continue;
        const body = try td.readFileAlloc(alloc, ent.name, max_block_bytes);
        try out.append(alloc, .{
            .name = try alloc.dupe(u8, ent.name[0 .. ent.name.len - 4]),
            .height = height,
            .raw = body,
        });
    }
    assert(out.items.len > 0);
    return out;
}

fn add_case(
    alloc: std.mem.Allocator,
    tmp_dir: []const u8,
    cases: *std.ArrayList(Case),
    label: []const u8,
    height: u32,
    bytes: []const u8,
) !void {
    const id: u32 = @intCast(cases.items.len);
    const path = try std.fmt.allocPrint(alloc, "{s}/case_{d:0>5}.bin", .{ tmp_dir, id });
    const f = try std.fs.createFileAbsolute(path, .{ .truncate = true });
    defer f.close();
    try f.writeAll(bytes);
    try cases.append(alloc, .{
        .id = id,
        .height = height,
        .label = try alloc.dupe(u8, label),
        .path = path,
    });
}

fn eval_ziggura(alloc: std.mem.Allocator, bin: []const u8, c: Case) !Verdict {
    var hbuf: [16]u8 = undefined;
    const hstr = std.fmt.bufPrint(&hbuf, "{d}", .{c.height}) catch unreachable;
    const res = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = &.{ bin, "inspect", "mainnet", hstr, c.path },
        .max_output_bytes = 1024 * 1024,
    });
    defer {
        alloc.free(res.stdout);
        alloc.free(res.stderr);
    }
    for ([_][]const u8{ "panic:", "unreachable", "Segmentation fault", "Aborted" }) |m| {
        if (std.mem.indexOf(u8, res.stderr, m) != null) return .{ .accepted = false, .crashed = true };
    }
    const ok = switch (res.term) {
        .Exited => |code| code == 0,
        else => return .{ .accepted = false, .crashed = true },
    };
    if (!ok) return .{ .accepted = false };
    var v = Verdict{ .accepted = true };
    var lines = std.mem.splitScalar(u8, res.stdout, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "mainnet height ")) {
            var toks = std.mem.tokenizeScalar(u8, line, ' ');
            _ = toks.next();
            _ = toks.next();
            _ = toks.next();
            if (toks.next()) |hh| if (hh.len == 64) @memcpy(&v.hash, hh);
        } else if (std.mem.indexOf(u8, line, " transactions,") != null) {
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
            v.tx_count = std.fmt.parseUnsigned(u32, line[0..sp], 10) catch 0;
        }
    }
    return v;
}

fn eval_oracle(alloc: std.mem.Allocator, oracle: []const u8, c: Case) !Verdict {
    var hbuf: [16]u8 = undefined;
    const hstr = std.fmt.bufPrint(&hbuf, "{d}", .{c.height}) catch unreachable;
    const res = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = &.{ oracle, hstr, c.path },
        .max_output_bytes = 1024 * 1024,
    });
    defer {
        alloc.free(res.stdout);
        alloc.free(res.stderr);
    }
    const line = std.mem.trim(u8, res.stdout, " \r\n");
    if (!std.mem.startsWith(u8, line, "OK ")) return .{ .accepted = false };
    var toks = std.mem.tokenizeScalar(u8, line, ' ');
    _ = toks.next();
    const hh = toks.next() orelse return .{ .accepted = false };
    const txs = toks.next() orelse return .{ .accepted = false };
    var v = Verdict{ .accepted = true };
    if (hh.len == 64) @memcpy(&v.hash, hh);
    v.tx_count = std.fmt.parseUnsigned(u32, txs, 10) catch 0;
    return v;
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const cfg = try parse_args(alloc);
    const zakura_opt = try find_zakura(alloc, cfg.zakura);
    if (zakura_opt == null) {
        if (cfg.require_zakura) {
            print("FAIL sibling ../zakura repo not found\n", .{});
            std.process.exit(1);
        }
        print("SKIP diff_zakura: sibling ../zakura repo not found\n", .{});
        return;
    }

    const zig_bin = try ensure_ziggura_bin(alloc, cfg.bin);
    const oracle_bin = try build_oracle(alloc, zakura_opt.?);
    const corpus = try load_corpus(alloc);

    const tmp_dir = try std.fmt.allocPrint(alloc, "/tmp/ziggura-diff-{d}", .{cfg.seed});
    std.fs.deleteTreeAbsolute(tmp_dir) catch {};
    try std.fs.makeDirAbsolute(tmp_dir);
    defer std.fs.deleteTreeAbsolute(tmp_dir) catch {};

    var cases: std.ArrayList(Case) = .empty;
    for (corpus.items) |blk| {
        try add_case(alloc, tmp_dir, &cases, blk.name, blk.height, blk.raw);
    }
    var prng = std.Random.DefaultPrng.init(cfg.seed);
    const rng = prng.random();
    for (0..cfg.mutations) |_| {
        const blk = corpus.items[rng.uintLessThan(usize, corpus.items.len)];
        const roll = rng.uintLessThan(u32, 100);
        if (roll < 70) {
            const mut = try alloc.dupe(u8, blk.raw);
            const pos = if (roll < 35)
                rng.uintLessThan(usize, @min(mainnet_header_bytes, mut.len))
            else
                rng.uintLessThan(usize, mut.len);
            mut[pos] ^= @as(u8, 1) << rng.int(u3);
            try add_case(alloc, tmp_dir, &cases, blk.name, blk.height, mut);
        } else if (roll < 90) {
            const cut = 1 + rng.uintLessThan(usize, @max(@as(usize, 1), blk.raw.len - 1));
            try add_case(alloc, tmp_dir, &cases, blk.name, blk.height, blk.raw[0..cut]);
        } else {
            const mut = try alloc.alloc(u8, blk.raw.len + 1);
            @memcpy(mut[0..blk.raw.len], blk.raw);
            mut[blk.raw.len] = 0xab;
            try add_case(alloc, tmp_dir, &cases, blk.name, blk.height, mut);
        }
    }

    var accepted: u32 = 0;
    var rejected: u32 = 0;
    for (cases.items) |c| {
        const zv = try eval_ziggura(alloc, zig_bin, c);
        const ov = try eval_oracle(alloc, oracle_bin, c);
        if (zv.crashed) {
            print("FAIL Ziggura crashed on case {d} ({s})\n", .{ c.id, c.label });
            std.process.exit(1);
        }
        if (zv.accepted != ov.accepted or
            (zv.accepted and (!std.mem.eql(u8, &zv.hash, &ov.hash) or zv.tx_count != ov.tx_count)))
        {
            print(
                "FAIL mismatch on case {d} ({s}): ziggura={} zakura={}\n",
                .{ c.id, c.label, zv.accepted, ov.accepted },
            );
            std.process.exit(1);
        }
        if (zv.accepted) accepted += 1 else rejected += 1;
    }
    print(
        "PASS diff_zakura: {d} cases ({d} accepted, {d} rejected, 0 mismatches, 0 crashes)\n",
        .{ cases.items.len, accepted, rejected },
    );
}
