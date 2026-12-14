//! Pasta-specialized Montgomery arithmetic for Pallas Fp and Vesta Fq.
//!
//! Both Pasta primes satisfy `m[2] == 0`, `m[3] == 2^62`, and `2 * m < 2^256`.
//! This eliminates half of the Montgomery reduction multiplications (8 instead of 16)
//! and supports a dedicated 18-multiply squaring path. On x86_64 targets with BMI2+ADX,
//! inline `mulx`/`adcx`/`adox` assembly executes branchless CIOS multiplication, squaring,
//! and Montgomery reduction; all other targets and comptime use portable Zig.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const use_x86_bmi2_adx = builtin.zig_backend == .stage2_llvm and
    builtin.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2) and
    std.Target.x86.featureSetHas(builtin.cpu.features, .adx);

const cios_regs = [5][]const u8{ "%r8", "%r9", "%r10", "%r11", "%r12" };

fn comptime_mul_acc(comptime iter: usize) []const u8 {
    comptime {
        assert(iter < 4);
        assert(cios_regs.len == 5);
        const r0 = cios_regs[iter % 5];
        const r1 = cios_regs[(iter + 1) % 5];
        const r2 = cios_regs[(iter + 2) % 5];
        const r3 = cios_regs[(iter + 3) % 5];
        const r4 = cios_regs[(iter + 4) % 5];
        const offs = [4][]const u8{ "0", "8", "16", "24" };
        const off = offs[iter];
        if (iter == 0) {
            return "movq 0(%rdi), %rdx\n" ++
                "mulx 0(%rsi), " ++ r0 ++ ", " ++ r1 ++ "\n" ++
                "mulx 8(%rsi), %rax, " ++ r2 ++ "\n" ++
                "addq %rax, " ++ r1 ++ "\n" ++
                "mulx 16(%rsi), %rax, " ++ r3 ++ "\n" ++
                "adcq %rax, " ++ r2 ++ "\n" ++
                "mulx 24(%rsi), %rax, " ++ r4 ++ "\n" ++
                "adcq %rax, " ++ r3 ++ "\n" ++
                "adcq $0, " ++ r4 ++ "\n";
        }
        return "movq " ++ off ++ "(%rdi), %rdx\n" ++
            "xorl %eax, %eax\n" ++
            "mulx 0(%rsi), %rax, %rcx\n" ++
            "adcx %rax, " ++ r0 ++ "\n" ++
            "adox %rcx, " ++ r1 ++ "\n" ++
            "mulx 8(%rsi), %rax, %rcx\n" ++
            "adcx %rax, " ++ r1 ++ "\n" ++
            "adox %rcx, " ++ r2 ++ "\n" ++
            "mulx 16(%rsi), %rax, %rcx\n" ++
            "adcx %rax, " ++ r2 ++ "\n" ++
            "adox %rcx, " ++ r3 ++ "\n" ++
            "mulx 24(%rsi), %rax, %rcx\n" ++
            "adcx %rax, " ++ r3 ++ "\n" ++
            "adox %rcx, " ++ r4 ++ "\n" ++
            "movl $0, %eax\n" ++
            "adcx %rax, " ++ r4 ++ "\n";
    }
}

fn comptime_cios_reduce(comptime iter: usize) []const u8 {
    comptime {
        assert(iter < 4);
        assert(cios_regs.len == 5);
        const r0 = cios_regs[iter % 5];
        const r1 = cios_regs[(iter + 1) % 5];
        const r2 = cios_regs[(iter + 2) % 5];
        const r3 = cios_regs[(iter + 3) % 5];
        const r4 = cios_regs[(iter + 4) % 5];
        // %r13 points to params = .{ m0, m1, mont_inv, m3 }.
        return "movq " ++ r0 ++ ", %rdx\n" ++
            "imulq 16(%r13), %rdx\n" ++
            "xorl %eax, %eax\n" ++
            "mulx 0(%r13), %rax, %rcx\n" ++
            "adcx %rax, " ++ r0 ++ "\n" ++
            "adcx %rcx, " ++ r1 ++ "\n" ++
            "mulx 8(%r13), %rax, %rcx\n" ++
            "adox %rax, " ++ r1 ++ "\n" ++
            "adcx %rcx, " ++ r2 ++ "\n" ++
            "adox " ++ r0 ++ ", " ++ r2 ++ "\n" ++
            "adcx " ++ r0 ++ ", " ++ r3 ++ "\n" ++
            "adox " ++ r0 ++ ", " ++ r3 ++ "\n" ++
            "adcx " ++ r0 ++ ", " ++ r4 ++ "\n" ++
            "adox " ++ r0 ++ ", " ++ r4 ++ "\n" ++
            "movq %rdx, %rax\n" ++
            "shlq $62, %rax\n" ++
            "shrq $2, %rdx\n" ++
            "addq %rax, " ++ r3 ++ "\n" ++
            "adcq %rdx, " ++ r4 ++ "\n";
    }
}

fn comptime_mul_asm() []const u8 {
    comptime {
        assert(cios_regs.len == 5);
        assert(std.mem.eql(u8, cios_regs[4], "%r12"));
        return comptime_mul_acc(0) ++ comptime_cios_reduce(0) ++
            comptime_mul_acc(1) ++ comptime_cios_reduce(1) ++
            comptime_mul_acc(2) ++ comptime_cios_reduce(2) ++
            comptime_mul_acc(3) ++ comptime_cios_reduce(3) ++
            "movq %r12, %rax\n" ++
            "movq %r8, %rcx\n" ++
            "movq %r9, %rdx\n" ++
            "movq %r10, %r11\n" ++
            "subq 0(%r13), %rax\n" ++
            "sbbq 8(%r13), %rcx\n" ++
            "sbbq $0, %rdx\n" ++
            "sbbq 24(%r13), %r11\n" ++
            "cmovncq %rax, %r12\n" ++
            "cmovncq %rcx, %r8\n" ++
            "cmovncq %rdx, %r9\n" ++
            "cmovncq %r11, %r10\n";
    }
}

const sq_regs = [8][]const u8{ "%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15" };

fn comptime_sq_prod() []const u8 {
    comptime {
        assert(sq_regs.len == 8);
        assert(std.mem.eql(u8, sq_regs[7], "%r15"));
        return "movq 0(%rdi), %rdx\n" ++
            "mulx 8(%rdi), %r9, %r10\n" ++
            "mulx 16(%rdi), %rax, %r11\n" ++
            "addq %rax, %r10\n" ++
            "mulx 24(%rdi), %rax, %r12\n" ++
            "adcq %rax, %r11\n" ++
            "adcq $0, %r12\n" ++
            "movq 8(%rdi), %rdx\n" ++
            "mulx 16(%rdi), %rax, %rcx\n" ++
            "addq %rax, %r11\n" ++
            "adcq %rcx, %r12\n" ++
            "movl $0, %r13d\n" ++
            "adcq $0, %r13\n" ++
            "mulx 24(%rdi), %rax, %rcx\n" ++
            "addq %rax, %r12\n" ++
            "adcq %rcx, %r13\n" ++
            "movl $0, %r14d\n" ++
            "adcq $0, %r14\n" ++
            "movq 16(%rdi), %rdx\n" ++
            "mulx 24(%rdi), %rax, %rcx\n" ++
            "addq %rax, %r13\n" ++
            "adcq %rcx, %r14\n" ++
            "movl $0, %r15d\n" ++
            "adcq $0, %r15\n" ++
            "addq %r9, %r9\n" ++
            "adcq %r10, %r10\n" ++
            "adcq %r11, %r11\n" ++
            "adcq %r12, %r12\n" ++
            "adcq %r13, %r13\n" ++
            "adcq %r14, %r14\n" ++
            "adcq %r15, %r15\n" ++
            "movq 0(%rdi), %rdx\n" ++
            "mulx %rdx, %r8, %rax\n" ++
            "addq %rax, %r9\n" ++
            "movq 8(%rdi), %rdx\n" ++
            "mulx %rdx, %rax, %rcx\n" ++
            "adcq %rax, %r10\n" ++
            "adcq %rcx, %r11\n" ++
            "movq 16(%rdi), %rdx\n" ++
            "mulx %rdx, %rax, %rcx\n" ++
            "adcq %rax, %r12\n" ++
            "adcq %rcx, %r13\n" ++
            "movq 24(%rdi), %rdx\n" ++
            "mulx %rdx, %rax, %rcx\n" ++
            "adcq %rax, %r14\n" ++
            "adcq %rcx, %r15\n";
    }
}

fn comptime_sq_reduce_step(comptime i: usize) []const u8 {
    comptime {
        assert(i < 4);
        assert(sq_regs.len == 8);
        const s0 = sq_regs[i];
        const s1 = sq_regs[i + 1];
        const s2 = sq_regs[i + 2];
        const s3 = sq_regs[i + 3];
        const s4 = sq_regs[i + 4];
        const carry_capture = if (i < 3)
            "movl $0, %eax\n" ++
                "adcx %rax, " ++ s0 ++ "\n" ++
                "adox %rax, " ++ s0 ++ "\n"
        else
            "";
        const carry_shift_add = if (i < 3)
            "adcq $0, " ++ s0 ++ "\n"
        else
            "";
        const prev_carry_add = if (i == 0)
            ""
        else if (i < 3)
            "addq " ++ sq_regs[i - 1] ++ ", " ++ s4 ++ "\n" ++
                "adcq $0, " ++ s0 ++ "\n"
        else
            "addq " ++ sq_regs[i - 1] ++ ", " ++ s4 ++ "\n";
        return "movq " ++ s0 ++ ", %rdx\n" ++
            "imulq 16(%rsi), %rdx\n" ++
            "xorl %eax, %eax\n" ++
            "mulx 0(%rsi), %rax, %rcx\n" ++
            "adcx %rax, " ++ s0 ++ "\n" ++
            "adcx %rcx, " ++ s1 ++ "\n" ++
            "mulx 8(%rsi), %rax, %rcx\n" ++
            "adox %rax, " ++ s1 ++ "\n" ++
            "adcx %rcx, " ++ s2 ++ "\n" ++
            "adox " ++ s0 ++ ", " ++ s2 ++ "\n" ++
            "adcx " ++ s0 ++ ", " ++ s3 ++ "\n" ++
            "adox " ++ s0 ++ ", " ++ s3 ++ "\n" ++
            "adcx " ++ s0 ++ ", " ++ s4 ++ "\n" ++
            "adox " ++ s0 ++ ", " ++ s4 ++ "\n" ++
            carry_capture ++
            "movq %rdx, %rax\n" ++
            "shlq $62, %rax\n" ++
            "shrq $2, %rdx\n" ++
            "addq %rax, " ++ s3 ++ "\n" ++
            "adcq %rdx, " ++ s4 ++ "\n" ++
            carry_shift_add ++
            prev_carry_add;
    }
}

fn comptime_sq_asm() []const u8 {
    comptime {
        assert(sq_regs.len == 8);
        assert(std.mem.eql(u8, sq_regs[4], "%r12"));
        return comptime_sq_prod() ++
            comptime_sq_reduce_step(0) ++
            comptime_sq_reduce_step(1) ++
            comptime_sq_reduce_step(2) ++
            comptime_sq_reduce_step(3) ++
            "movq %r12, %rax\n" ++
            "movq %r13, %rcx\n" ++
            "movq %r14, %rdx\n" ++
            "movq %r15, %r8\n" ++
            "subq 0(%rsi), %rax\n" ++
            "sbbq 8(%rsi), %rcx\n" ++
            "sbbq $0, %rdx\n" ++
            "sbbq 24(%rsi), %r8\n" ++
            "cmovncq %rax, %r12\n" ++
            "cmovncq %rcx, %r13\n" ++
            "cmovncq %rdx, %r14\n" ++
            "cmovncq %r8, %r15\n";
    }
}

fn comptime_from_mont_asm() []const u8 {
    comptime {
        assert(cios_regs.len == 5);
        assert(std.mem.eql(u8, cios_regs[0], "%r8"));
        return "xorl %r12d, %r12d\n" ++
            comptime_cios_reduce(0) ++
            comptime_cios_reduce(1) ++
            comptime_cios_reduce(2) ++
            comptime_cios_reduce(3) ++
            "movq %r12, %rax\n" ++
            "movq %r8, %rcx\n" ++
            "movq %r9, %rdx\n" ++
            "movq %r10, %r11\n" ++
            "subq 0(%r13), %rax\n" ++
            "sbbq 8(%r13), %rcx\n" ++
            "sbbq $0, %rdx\n" ++
            "sbbq 24(%r13), %r11\n" ++
            "cmovncq %rax, %r12\n" ++
            "cmovncq %rcx, %r8\n" ++
            "cmovncq %rdx, %r9\n" ++
            "cmovncq %r11, %r10\n";
    }
}

const mul_asm_str = comptime_mul_asm();
const sq_asm_str = comptime_sq_asm();
const from_mont_asm_str = comptime_from_mont_asm();

pub fn Ops(comptime modulus: [4]u64, comptime mont_inv: u64) type {
    comptime {
        assert(modulus[2] == 0);
        assert(modulus[3] == (@as(u64, 1) << 62));
        assert(modulus[0] *% mont_inv == std.math.maxInt(u64));
    }

    const m0: u64 = modulus[0];
    const m1: u64 = modulus[1];
    const m3: u64 = modulus[3];
    const p_u256: u256 = @as(u256, m0) |
        (@as(u256, m1) << 64) |
        (@as(u256, m3) << 192);
    const params: [4]u64 = .{ m0, m1, mont_inv, m3 };

    const p_ci: comptime_int = p_u256;
    const pow2_hi: [16][4]u64 = comptime blk: {
        @setEvalBranchQuota(20_000);
        var tbl: [16][4]u64 = undefined;
        var cur: comptime_int = (1 << 256) % p_ci;
        for (0..16) |i| {
            tbl[i] = .{
                @intCast(cur & std.math.maxInt(u64)),
                @intCast((cur >> 64) & std.math.maxInt(u64)),
                @intCast((cur >> 128) & std.math.maxInt(u64)),
                @intCast((cur >> 192) & std.math.maxInt(u64)),
            };
            cur = (cur << 32) % p_ci;
        }
        break :blk tbl;
    };
    const pow2_lo: [32][4]u64 = comptime blk: {
        @setEvalBranchQuota(20_000);
        var tbl: [32][4]u64 = undefined;
        var cur: comptime_int = (1 << 256) % p_ci;
        for (0..32) |i| {
            tbl[i] = .{
                @intCast(cur & std.math.maxInt(u64)),
                @intCast((cur >> 64) & std.math.maxInt(u64)),
                @intCast((cur >> 128) & std.math.maxInt(u64)),
                @intCast((cur >> 192) & std.math.maxInt(u64)),
            };
            cur = (cur << 1) % p_ci;
        }
        break :blk tbl;
    };

    return struct {
        inline fn to_u256(w: [4]u64) u256 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            return @as(u256, w[0]) |
                (@as(u256, w[1]) << 64) |
                (@as(u256, w[2]) << 128) |
                (@as(u256, w[3]) << 192);
        }

        inline fn from_u256(v: u256) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            return .{
                @truncate(v),
                @truncate(v >> 64),
                @truncate(v >> 128),
                @truncate(v >> 192),
            };
        }

        pub inline fn canonical(a: [4]u64) bool {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            if (a[3] != m3) return a[3] < m3;
            if (a[2] != 0) return false;
            if (a[1] != m1) return a[1] < m1;
            return a[0] < m0;
        }

        inline fn reduce_once_portable(l: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            const x = to_u256(l);
            const d = x -% p_u256;
            const y = if (d >> 255 != 0) x else d;
            return from_u256(y);
        }

        pub inline fn add(a: [4]u64, b: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 < (@as(u64, 1) << 63));
            }
            const x = to_u256(a) +% to_u256(b);
            const d = x -% p_u256;
            const y = if (d >> 255 != 0) x else d;
            return from_u256(y);
        }

        pub inline fn sub(a: [4]u64, b: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 < (@as(u64, 1) << 63));
            }
            const d = to_u256(a) -% to_u256(b);
            const y = if (d >> 255 != 0) d +% p_u256 else d;
            return from_u256(y);
        }

        inline fn mont_reduce_step_portable(t0: u64, t1: u64, t2: u64, t3: u64, t4: u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            const k: u64 = t0 *% mont_inv;
            const p0: u128 = @as(u128, t0) +% (@as(u128, k) *% @as(u128, m0));
            const p1: u128 = @as(u128, t1) +% (@as(u128, k) *% @as(u128, m1)) +% (p0 >> 64);
            const p2: u128 = @as(u128, t2) +% (p1 >> 64);
            const p3: u128 = @as(u128, t3) +% (@as(u128, k) << 62) +% (p2 >> 64);
            return .{
                @truncate(p1),
                @truncate(p2),
                @truncate(p3),
                t4 +% @as(u64, @truncate(p3 >> 64)),
            };
        }

        pub fn mul_portable(a: [4]u64, b: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            var t = [4]u64{ 0, 0, 0, 0 };
            inline for (0..4) |i| {
                const ai: u128 = a[i];
                const p0: u128 = @as(u128, t[0]) +% ai *% b[0];
                const p1: u128 = @as(u128, t[1]) +% ai *% b[1] +% (p0 >> 64);
                const p2: u128 = @as(u128, t[2]) +% ai *% b[2] +% (p1 >> 64);
                const p3: u128 = @as(u128, t[3]) +% ai *% b[3] +% (p2 >> 64);
                t = mont_reduce_step_portable(
                    @truncate(p0),
                    @truncate(p1),
                    @truncate(p2),
                    @truncate(p3),
                    @truncate(p3 >> 64),
                );
            }
            return reduce_once_portable(t);
        }

        inline fn mul_x86(a: [4]u64, b: [4]u64) [4]u64 {
            comptime {
                assert(use_x86_bmi2_adx);
                assert(m3 == (@as(u64, 1) << 62));
            }
            var o0: u64 = undefined;
            var o1: u64 = undefined;
            var o2: u64 = undefined;
            var o3: u64 = undefined;
            asm (mul_asm_str
                : [o0] "={r12}" (o0),
                  [o1] "={r8}" (o1),
                  [o2] "={r9}" (o2),
                  [o3] "={r10}" (o3),
                : [a] "{rdi}" (&a),
                  [b] "{rsi}" (&b),
                  [p] "{r13}" (&params),
                : .{
                  .rax = true,
                  .rcx = true,
                  .rdx = true,
                  .r11 = true,
                  .cc = true,
                  .memory = true,
                });
            return .{ o0, o1, o2, o3 };
        }

        pub inline fn mul(a: [4]u64, b: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            if (!@inComptime() and use_x86_bmi2_adx) return mul_x86(a, b);
            return mul_portable(a, b);
        }

        inline fn reduce_8limbs_portable(s: [8]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            var t = s;
            var carry_top: u64 = 0;
            inline for (0..4) |i| {
                const k: u64 = t[i] *% mont_inv;
                const p0: u128 = @as(u128, t[i]) +% @as(u128, k) *% m0;
                const p1: u128 = @as(u128, t[i + 1]) +% @as(u128, k) *% m1 +% (p0 >> 64);
                t[i + 1] = @truncate(p1);
                const p2: u128 = @as(u128, t[i + 2]) +% (p1 >> 64);
                t[i + 2] = @truncate(p2);
                const p3: u128 = @as(u128, t[i + 3]) +% (@as(u128, k) << 62) +% (p2 >> 64);
                t[i + 3] = @truncate(p3);
                const c3: u64 = @truncate(p3 >> 64);
                if (i + 4 < 8) {
                    const p4: u128 = @as(u128, t[i + 4]) +% c3 +% carry_top;
                    t[i + 4] = @truncate(p4);
                    carry_top = @truncate(p4 >> 64);
                }
            }
            return reduce_once_portable(.{ t[4], t[5], t[6], t[7] });
        }

        pub fn sq_portable(a: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            const p01: u128 = @as(u128, a[0]) *% a[1];
            const p02: u128 = @as(u128, a[0]) *% a[2] +% (p01 >> 64);
            const p03: u128 = @as(u128, a[0]) *% a[3] +% (p02 >> 64);
            const p12: u128 = @as(u128, @as(u64, @truncate(p03))) +% @as(u128, a[1]) *% a[2];
            const p13: u128 = (p03 >> 64) +% @as(u128, a[1]) *% a[3] +% (p12 >> 64);
            const p23: u128 = @as(u128, a[2]) *% a[3] +% (p13 >> 64);

            const d0: u128 = @as(u128, a[0]) *% a[0];
            const d1: u128 = @as(u128, a[1]) *% a[1];
            const d2: u128 = @as(u128, a[2]) *% a[2];
            const d3: u128 = @as(u128, a[3]) *% a[3];

            const e1: u128 = (d0 >> 64) +% (@as(u128, @as(u64, @truncate(p01))) << 1);
            const e2: u128 = (e1 >> 64) +% @as(u128, @as(u64, @truncate(d1))) +%
                (@as(u128, @as(u64, @truncate(p02))) << 1);
            const e3: u128 = (e2 >> 64) +% (d1 >> 64) +%
                (@as(u128, @as(u64, @truncate(p12))) << 1);
            const e4: u128 = (e3 >> 64) +% @as(u128, @as(u64, @truncate(d2))) +%
                (@as(u128, @as(u64, @truncate(p13))) << 1);
            const e5: u128 = (e4 >> 64) +% (d2 >> 64) +%
                (@as(u128, @as(u64, @truncate(p23))) << 1);
            const e6: u128 = (e5 >> 64) +% @as(u128, @as(u64, @truncate(d3))) +%
                (@as(u128, @as(u64, @truncate(p23 >> 64))) << 1);
            const s7: u64 = @truncate((e6 >> 64) +% (d3 >> 64));

            return reduce_8limbs_portable(.{
                @truncate(d0),
                @truncate(e1),
                @truncate(e2),
                @truncate(e3),
                @truncate(e4),
                @truncate(e5),
                @truncate(e6),
                s7,
            });
        }

        inline fn sq_x86(a: [4]u64) [4]u64 {
            comptime {
                assert(use_x86_bmi2_adx);
                assert(m3 == (@as(u64, 1) << 62));
            }
            var o0: u64 = undefined;
            var o1: u64 = undefined;
            var o2: u64 = undefined;
            var o3: u64 = undefined;
            asm (sq_asm_str
                : [o0] "={r12}" (o0),
                  [o1] "={r13}" (o1),
                  [o2] "={r14}" (o2),
                  [o3] "={r15}" (o3),
                : [a] "{rdi}" (&a),
                  [p] "{rsi}" (&params),
                : .{
                  .rax = true,
                  .rcx = true,
                  .rdx = true,
                  .r8 = true,
                  .r9 = true,
                  .r10 = true,
                  .r11 = true,
                  .cc = true,
                  .memory = true,
                });
            return .{ o0, o1, o2, o3 };
        }

        pub inline fn sq(a: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            if (!@inComptime() and use_x86_bmi2_adx) return sq_x86(a);
            return sq_portable(a);
        }

        inline fn from_mont_x86(a: [4]u64) [4]u64 {
            comptime {
                assert(use_x86_bmi2_adx);
                assert(m3 == (@as(u64, 1) << 62));
            }
            var o0: u64 = undefined;
            var o1: u64 = a[0];
            var o2: u64 = a[1];
            var o3: u64 = a[2];
            var t3: u64 = a[3];
            asm (from_mont_asm_str
                : [o0] "={r12}" (o0),
                  [o1] "+{r8}" (o1),
                  [o2] "+{r9}" (o2),
                  [o3] "+{r10}" (o3),
                  [t3] "+{r11}" (t3),
                : [p] "{r13}" (&params),
                : .{ .rax = true, .rcx = true, .rdx = true, .cc = true });
            return .{ o0, o1, o2, o3 };
        }

        pub inline fn from_mont(a: [4]u64) [4]u64 {
            comptime {
                assert(modulus[2] == 0);
                assert(m3 == (@as(u64, 1) << 62));
            }
            if (!@inComptime() and use_x86_bmi2_adx) return from_mont_x86(a);
            var t = a;
            inline for (0..4) |_| {
                t = mont_reduce_step_portable(t[0], t[1], t[2], t[3], 0);
            }
            return reduce_once_portable(t);
        }

        /// Fast Kaliski almost-Montgomery inverse using `@ctz` multi-bit shifts.
        /// Given canonical `a_mont = a * 2^256 mod p`, returns `a^-1 * 2^256 mod p`.
        pub fn invert(a_mont: [4]u64) ?[4]u64 {
            const v0 = to_u256(a_mont);
            assert(v0 < p_u256);
            if (v0 == 0) return null;

            var u: u256 = p_u256;
            var v: u256 = v0;
            var r: u256 = 0;
            var s: u256 = 1;
            var k: u32 = 0;

            const tz0: u8 = @intCast(@ctz(v));
            v >>= tz0;
            k += tz0;

            while (v != 0) {
                assert(k <= 509);
                if (u > v) {
                    u -= v;
                    r += s;
                    const tz: u8 = @intCast(@ctz(u));
                    u >>= tz;
                    s <<= tz;
                    k += tz;
                } else {
                    v -= u;
                    if (v == 0) break;
                    s += r;
                    const tz: u8 = @intCast(@ctz(v));
                    v >>= tz;
                    r <<= tz;
                    k += tz;
                }
            }
            assert(u == 1 and r > 0 and r < p_u256);
            assert(k >= 1 and k <= 509);
            const pos_r = from_u256(p_u256 - r);
            const e_off: u32 = 512 - k;
            const t1 = mul(pos_r, pow2_hi[e_off >> 5]);
            return mul(t1, pow2_lo[e_off & 31]);
        }
    };
}

const testing = std.testing;

fn test_verify_ops(comptime modulus: [4]u64, comptime mont_inv: u64, seed: u64) !void {
    const Fast = Ops(modulus, mont_inv);
    const Ref = @import("../montgomery.zig").Field(modulus, mont_inv);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    const edges = [_][4]u64{
        .{ 0, 0, 0, 0 },
        .{ 1, 0, 0, 0 },
        .{ modulus[0] - 1, modulus[1], 0, modulus[3] },
        .{ std.math.maxInt(u64), std.math.maxInt(u64), std.math.maxInt(u64), modulus[3] - 1 },
        .{ 0, 0, 0, modulus[3] },
        .{ modulus[0], modulus[1] - 1, std.math.maxInt(u64), modulus[3] - 1 },
    };
    for (0..4096) |i| {
        var a = if (i < edges.len * edges.len)
            edges[i / edges.len]
        else
            [4]u64{
                rng.int(u64),
                rng.int(u64),
                rng.int(u64),
                rng.int(u64) & 0x3fff_ffff_ffff_ffff,
            };
        var b = if (i < edges.len * edges.len)
            edges[i % edges.len]
        else
            [4]u64{
                rng.int(u64),
                rng.int(u64),
                rng.int(u64),
                rng.int(u64) & 0x3fff_ffff_ffff_ffff,
            };
        while (!Ref.canonical(a)) a[3] -= 1;
        while (!Ref.canonical(b)) b[3] -= 1;

        try testing.expectEqual(Ref.canonical(a), Fast.canonical(a));
        try testing.expectEqual(Ref.add(a, b), Fast.add(a, b));
        try testing.expectEqual(Ref.sub(a, b), Fast.sub(a, b));
        const ref_mul = Ref.mul(a, b);
        try testing.expectEqual(ref_mul, Fast.mul_portable(a, b));
        try testing.expectEqual(ref_mul, Fast.mul(a, b));
        const ref_sq = Ref.mul(a, a);
        try testing.expectEqual(ref_sq, Fast.sq_portable(a));
        try testing.expectEqual(ref_sq, Fast.sq(a));
        try testing.expectEqual(Ref.mul(a, .{ 1, 0, 0, 0 }), Fast.from_mont(a));
        if ((a[0] | a[1] | a[2] | a[3]) == 0) {
            try testing.expectEqual(@as(?[4]u64, null), Fast.invert(a));
        } else {
            const inv = Fast.invert(a).?;
            try testing.expect(Fast.canonical(inv));
            const prod = Fast.from_mont(Fast.mul(a, inv));
            try testing.expectEqual([4]u64{ 1, 0, 0, 0 }, prod);
        }
    }
    assert(Fast.canonical(.{ 0, 0, 0, 0 }));
    assert(!Fast.canonical(modulus));
}

test "Pasta BMI2/ADX and portable Montgomery ops match reference across Fp and Fq" {
    const fp_mod: [4]u64 = .{
        0x992d30ed00000001,
        0x224698fc094cf91b,
        0x0000000000000000,
        0x4000000000000000,
    };
    const fp_inv: u64 = 0x992d30ecffffffff;
    const fq_mod: [4]u64 = .{
        0x8c46eb2100000001,
        0x224698fc0994a8dd,
        0x0000000000000000,
        0x4000000000000000,
    };
    const fq_inv: u64 = 0x8c46eb20ffffffff;
    try test_verify_ops(fp_mod, fp_inv, 0x5061_7374_6146_7031);
    try test_verify_ops(fq_mod, fq_inv, 0x5061_7374_6146_7132);
}
