# AGENTS.md

Instructions for AI coding agents and contributors working in **Ziggura** (`zcashlabs/ziggura`).

## Mandatory Style & Engineering Standard

**Read and strictly follow [TIGERSTYLE.md](TIGERSTYLE.md) before writing or editing any code.**

Every change in `src/` must obey all TigerStyle rules without exception:

- **Safety first**: Never weaken consensus checks, skip proofs outside explicit `--fast-sync` checkpoint paths, or bypass fail-closed error handling.
- **Function & line budgets**: `<= 70` lines per named function, `<= 100` columns per line, `zig fmt --check` clean.
- **Assertions**: Maintain `>= 2` `assert()` calls per named function (preconditions, invariants, postconditions). Use `comptime assert` for sizes/layouts/bounds. Never use `assert()` to validate untrusted external input — return explicit errors instead.
- **Control flow**: Zero recursion (direct or indirect). Zero `while (true)` loops — bound every loop explicitly.
- **Memory & stack**: Zero dynamic heap allocation in core subsystems (`std.heap.*` allowed only in startup files listed in `tools/lint/discipline.zig`). Keep large buffers (`Workspace`, `ledger.State`, scratch arrays) off the stack; Debug stack frames must remain `< 192 KiB` (`tools/lint/stack_check.zig`). Set `MAP_NORESERVE` on multi-GiB anonymous virtual `mmap` reservations.
- **Determinism**: Zero ambient time, sleep, or OS RNG in core subsystems (`tools/lint/discipline.zig`). Pass `now`, `std.Random`, and file handles explicitly.
- **Architecture DAG**: Respect the 18-layer dependency graph in `tools/lint/architecture.zig`. Import cross-layer symbols exclusively via `<layer>/root.zig`. Register all new test files in their layer's `root.zig` `test {}` block.
- **Build modes**: Only `Debug` and `ReleaseSafe` are permitted (`build.zig` panics on `ReleaseFast`/`ReleaseSmall`). Never use `@setRuntimeSafety(false)`, `@cImport`, or external C dependencies.

## Toolchain & Build Commands

Always use the pinned Zig `0.15.2` toolchain via `tools/zig` (bootstrap with `tools/bootstrap` if `.toolchain` is missing):

```bash
# Fast style + unit tests + audit + 12 deterministic traces
tools/zig build check -Doptimize=ReleaseSafe -j4 --summary all

# Full check: ReleaseSafe + Debug stack_check (< 192 KiB) + audit + determinism
tools/zig build verify -- --jobs 4

# Cross-compile verification
tools/zig build -Dtarget=aarch64-linux-gnu -Doptimize=ReleaseSafe -j4

# Node & CLI end-to-end tests (early_history, daemon, pin)
tools/zig build e2e -- --bin .lab/check-release/bin/ziggura all

# Differential consensus fuzzing against sibling ../zakura (if present)
tools/zig build diff-zakura
```

## Testing Expectations

- Add unit tests for every new module and bug fix (positive paths, negative/adversarial fail-closed paths, and boundary cases).
- Prefer seeded deterministic property tests (e.g., SplitMix64) over unseeded randomness.
- For performance work, always report real measured before/after wall-clock numbers with bit-for-bit matching digests/roots.
- Never modify sibling repositories (`../zakura`, `../common`, etc.) or overwrite preserved local artifacts under `.lab/`.

## Git & Pull Request Conventions

- Never push directly to `main`; create clean feature branches.
- Use **Conventional Commits** for commit messages and PR titles (`feat(scope): ...`, `fix(scope): ...`, `perf(scope): ...`, `test(scope): ...`, `docs: ...`).
- Write PR descriptions in **ASD-STE100** (Simplified Technical English: active voice, present tense, short unambiguous sentences) with concise visual diagrams (file tree `diff`, Mermaid flowcharts, and verification/benchmark tables).
