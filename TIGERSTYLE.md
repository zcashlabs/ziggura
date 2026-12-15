# TIGERSTYLE

Ziggura is written in **TigerStyle**, adapted from [TigerBeetle's `TIGER_STYLE.md`](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md) and NASA's Power of Ten rules for mission-critical consensus software.

Our design goals, in strict priority order:

1. **Safety** — Never lose consensus, corrupt state, panic unexpectedly, or weaken cryptographic checks.
2. **Performance** — Design for mechanical sympathy from the start: static memory, zero-copy views, batching, and cache-friendly data layouts.
3. **Developer Experience** — Small functions, explicit types, strict layer boundaries, and zero hidden control flow.

---

## Mechanically Enforced Rules

Every rule in this table is enforced automatically on every `tools/zig build check` and CI run:

| Rule | Limit / Policy | Enforcer |
| :--- | :--- | :--- |
| Function length | `<= 70` lines per named function | `tools/lint/style.zig` |
| Line width | `<= 100` UTF-8 columns | `tools/lint/style.zig` |
| Assertion density | `>= 2` `assert()` calls per named function (repo-wide minimum) | `tools/lint/style.zig` |
| Direct recursion | Forbidden (`0` direct self-calls) | `tools/lint/style.zig` |
| Unbounded loops | `while (true)` forbidden everywhere | `tools/lint/discipline.zig` |
| Runtime safety | `@setRuntimeSafety(false)` forbidden; `ReleaseFast`/`ReleaseSmall` rejected | `tools/lint/discipline.zig`, `build.zig` |
| External C/FFI | `@cImport`, `@cInclude`, `@extern`, `std.c`, `std.DynLib` forbidden | `tools/lint/discipline.zig` |
| Ambient time & RNG | `std.time.*`, `Thread.sleep`, `crypto.random` restricted to `devices` files only | `tools/lint/discipline.zig` |
| Dynamic heap | `std.heap.*` restricted to `startup` files only (all core memory is static or caller-owned) | `tools/lint/discipline.zig` |
| Layer DAG | Strict 17-layer acyclic DAG; cross-layer imports MUST go through `<layer>/root.zig` | `tools/lint/architecture.zig` |
| Formatting | `zig fmt --check` clean | `build.zig` |
| Debug stack frames | Max project function stack frame `< 192 KiB` (`196,608` B) in Debug builds | `tools/lint/stack_check.py` |
| Determinism | Debug and ReleaseSafe produce bit-for-bit identical simulator transcripts | `tools/check.py` |

---

## 1. Safety

### Control Flow
- **Simple, explicit control flow only.** No recursion (`0` direct or indirect recursive call cycles). Every algorithm (Merkle trees, script VMs, Equihash, serialization) uses explicit fixed-size stacks and bounded loops.
- **Put an explicit upper bound on every loop.** Never write `while (true)`. Every loop must have a statically provable or assertion-checked iteration limit.
- **Compound conditions:** Split complex `if` conditions or nest cleanly rather than stacking ambiguous boolean expressions. Always handle every branch explicitly; do not silently discard errors with `catch {}` unless best-effort cleanup is explicitly justified and documented.

### Memory & Allocation
- **Allocate everything at startup.** Core subsystems (`common`, `crypto`, `chain`, `consensus`, `storage`, `state`, `mempool`, `quic`, `wire`, `node`, `p2p`, `rpc`) perform zero dynamic heap allocation during normal execution.
- **Use caller-owned fixed workspaces.** Large scratch structures (e.g., `ledger.State`, `Workspace`, `Reservation`, Equihash tables) must be passed by pointer (`*Workspace`), never returned or copied by value on the stack.
- **Reserve virtual address space explicitly.** Multi-GiB anonymous `mmap` reservations must set `MAP_NORESERVE` (`@hasField(p.MAP, "NORESERVE")`) so hosts with 16 GiB RAM demand-page cleanly.
- **Keep Debug stack frames small (`< 192 KiB`).** In Debug builds Zig does not optimize out stack copies; bind struct pointers (`const mem = &self.memory;`) instead of copying large fields into stack locals.

### Assertions
- **Assertions are a force multiplier for discovering bugs.** Aim for **at least 2 assertions per function** — check preconditions on entry, invariants in the middle, and postconditions on exit.
- **Split compound assertions:** Prefer `assert(a); assert(b);` over `assert(a and b);` when failure diagnostics benefit from knowing which invariant tripped.
- **Assert both positive and negative space:** Assert what you expect to be true *and* what must never happen.
- **Use `comptime assert(...)`** for wire sizes, struct layouts, table bounds, power-of-two capacities, and protocol constants.
- **Never use assertions to validate untrusted input.** Untrusted bytes from disk, peers, or RPC must return explicit errors (`error.CorruptSnapshot`, `error.InvalidBlock`, etc.) and fail closed. Assertions catch programmer bugs and violated internal invariants.
- **Never disable runtime safety.** Ziggura ships in `ReleaseSafe` (and tests in `Debug` + `ReleaseSafe`). `ReleaseFast` and `ReleaseSmall` are rejected by `build.zig`.

### Arithmetic & Types
- **Use explicitly sized integer types** (`u8`, `u16`, `u32`, `u64`, `i64`, `u256`). Avoid `usize` in wire formats, state structures, and consensus math; convert explicitly at slice boundaries.
- **Prevent overflow explicitly.** Use checked arithmetic (`std.math.add`, `std.math.mul`) on untrusted or monetary values (`max_money = 21_000_000 * 10^8`), saturating arithmetic (`+|`, `-|`) only for monotonic counters/deadlines where saturation is the intended semantics, and assert bounds before `@intCast`.
- **Fail closed.** Unknown versions, unknown bundle types, non-canonical encodings, trailing bytes, or truncated payloads must always return an explicit error.

### Zero Ambient State
- **Core logic must be 100% deterministic.** Never read wall-clock time, OS randomness, environment variables, or filesystem globals inside core subsystems. Pass `now: u64`, `rng: std.Random`, and `dir: std.fs.Dir` explicitly as parameters from the thin `daemon` / `cli` edge.

---

## 2. Performance

- **Think about performance at design time**, before writing code: do back-of-the-envelope calculations for network, disk, memory bandwidth, and CPU cycles.
- **Batch work.** Amortize fixed costs (Groth16 batch verification, cross-tx Halo 2 batching, batch-affine curve inversions, grouped journal commits, SIMD radix-2^29 field kernels).
- **Zero-copy parsing.** Parse wire packets, blocks, and v7 transactions as zero-copy views (`[]const u8` slices) backed by caller-owned buffers.
- **Cache-friendly layouts.** Align hot tables (64-byte cache lines), keep hot paths branchless where appropriate, and avoid pointer chasing.
- **Measure before and after.** Every optimization must report real, apples-to-apples wall-clock measurements on real data with bit-for-bit identical consensus outputs.

---

## 3. Developer Experience

### Architecture: 17-Layer Acyclic DAG
Imports must flow strictly downward through `<layer>/root.zig` (`tools/lint/architecture.zig`):

```text
common, crypto
  -> chain
  -> consensus
  -> storage
  -> state
  -> mempool
  -> quic -> wire
  -> node
  -> p2p
  -> rpc
  -> daemon
  -> audit
  -> sim
  -> cli
```

- Every `.zig` file in `src/` must belong to a registered layer.
- Cross-layer imports must target `<layer>/root.zig`, never internal files.
- Never import `*_test.zig` files from non-root production code; wire test files via the subsystem's `root.zig` `test {}` block (checked by `src/tests.zig`).

### Naming, Structure & Comments
- **Keep functions under 70 lines** and **lines under 100 columns**. Decompose cleanly around a single responsibility without fragmenting into trivial one-line wrappers.
- **Use snake_case** for functions, variables, and files; **PascalCase** for types and type factories. Put units in names (`timeout_ms`, `header_bytes`, `max_actions`, `slot_count`).
- **Write comments that explain *why*** — protocol ZIP citations, security invariants, subtle ordering requirements, and non-obvious trade-offs. Do not narrate what the syntax already says.
- **Put tests next to the code** (or in `*_test.zig` wired into `root.zig`): include known-answer vectors, negative/adversarial inputs, differential checks, and seeded deterministic property tests.

---

## Verification Checklist

Before committing or opening a PR:

```bash
# 1. Style, formatting, architecture DAG, discipline, unit tests, audit, and 12 traces
tools/zig build check -Doptimize=ReleaseSafe -j4 --summary all

# 2. Full verification driver: Debug + ReleaseSafe stack check (< 192 KiB) and determinism
python3 tools/check.py --jobs 4

# 3. Cross-compile check (ARM64)
tools/zig build -Dtarget=aarch64-linux-gnu -Doptimize=ReleaseSafe -j4

# 4. Core CLI & node E2E tests
python3 -B -m tools.tests.node.early_history_test --bin .lab/check-release/bin/ziggura
python3 -B -m tools.tests.node.daemon_test --bin .lab/check-release/bin/ziggura
python3 -B -m tools.tests.network.pin_test --bin .lab/check-release/bin/ziggura
```
