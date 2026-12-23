# Ziggura v2 P2P Specification Conformance & DST Proptest Matrix

> **Spec Baseline:** [`zakura-core/zakura#3035`](https://github.com/zakura-core/zakura/pull/3035) (`3b076b28382274c4fc25a1ac7eca22b99ffc78c7`, targeting Zakura `v1.10.1` / `f4df2a7e43`).
> **DST Suite Location:** `src/sim/p2p/{root,transport,discovery,sync,relay}.zig` (`ziggura-lab proptest <seed> <cases> p2p`).

---

## 1. TigerStyle DST Proptest Architecture

The unified P2P v2 specification DST proptest suite (`src/sim/p2p/root.zig`) exercises Ziggura's production `quic`, `wire`, `p2p`, and `node` code through `<layer>/root.zig` boundaries across **4 domains**, **24 sub-suites**, and **32 fault-injection detectors**:

| Domain Module | Specs Covered | Sub-Suites (6 per domain) | Fault Modes | CLI / Test Filter |
| :--- | :--- | :--- | :---: | :--- |
| `src/sim/p2p/transport.zig` | `00`, `01`, `02`, `zakura-quic` | `registry_wire`, `pq_identity_tls`, `quic_transport_dst`, `control_handshake`, `prelude_framing_dst`, `mux_session_hygiene` | 6 | `p2p_transport:` |
| `src/sim/p2p/discovery.zig` | `03` | `record_codec`, `wire_codec`, `book_state`, `session_conformant`, `session_adversarial`, `local_and_peers` | 8 | `p2p_discovery:` |
| `src/sim/p2p/sync.zig` | `04`, `05` | `header_wire_bounds`, `fork_locator_planner`, `header_exchange_dst`, `block_wire_bounds`, `block_exchange_dst`, `ibd_v2_scheduler_dst` | 7 | `p2p_sync:` |
| `src/sim/p2p/relay.zig` | `06`, `07`, `08`, `09` | `tx_relay_wire`, `tx_relay_dst`, `bpv1_wire_commit`, `bpv1_channels_wants`, `bpv1_mesh_route`, `dual_stack_integration` | 11 | `p2p_relay:` |

### Engineering Invariants Enforced

- **Deterministic execution**: SplitMix64 (`common.seed.Random`), explicit virtual clocks, zero ambient time or OS RNG, bit-for-bit matching Blake2b256 transcript digests across `Debug` and `ReleaseSafe`.
- **Uniform 24-suite sweep**: `root.zig` maps `case_seed % 4` to domain and passes `case_seed >> 2` as the inner seed (avoiding `gcd(4, 6) = 2` parity aliasing) while preserving exact `proptest <fail.seed> 1 p2p` counterexample replay.
- **Zero hot-path allocations**: Every domain module allocates a single startup `Runner` workspace via `allocator.create(Runner)` and is verified with a `CountingAllocator` (`allocs == 1`, `frees == 1`, `resizes == 0`, `remaps == 0`).
- **TigerStyle compliance**: All files pass `tools/lint/style.zig` (`<= 70` lines/fn, `<= 100` columns/line, `>= 2` `assert()`/fn, zero recursion, zero `while (true)`, strict 18-layer DAG, `zig fmt --check`) and `tools/lint/stack_check.zig` (`< 192 KiB` Debug stack frames).
- **Detector verification**: Every one of the 32 `Fault` modes is verified to trigger `error.PropertyFailed` with its exact expected `FailureClass` and replay identically at `cases = 1`.

---

## 2. Spec Compliance Audit & Remediation Status

Auditing Ziggura's `main` (`cefe26c`) against normative `MUST` / `MUST NOT` rules in Specs `00`–`09` identified **32 compliance divergences**. **30 items are now FIXED** and enforced by both unit tests and the tightened `src/sim/p2p/` DST proptests; **2 transport-profile items** (`T2`, `T3`) remain tracked below.

### Specs 00, 01, 02 — Registry, QUIC Transport, PQ Identity, Handshake & Regulation

| # | Status | Spec Reference | Ziggura Location | Resolution / Remaining Gap |
| :-: | :-: | :--- | :--- | :--- |
| T1 | **FIXED** | Spec 01 §4.7, §9.1 (`MAX_EARLIER_NODE_IDS = 30`) | `src/quic/tls/auth.zig` | Set `max_earlier_node_ids = 30` (`max_node_keys - 2`) and enforced `s >= 2` distinct signing tags in `shortest_prefix_keeping`. |
| T2 | Open | Spec 01 §3.3, §6.7; Spec 02 §5.3 rule 3 | `src/quic/transport.zig`, `src/quic/params.zig`, `src/p2p/v2/exchange/control.zig` | `idle_timeout_us` (`15 s` vs `150 s`), control timeout (`120 s` vs `149,999 ms`), `max_udp_payload_size` (`65,527` vs `1,472`), `active_connection_id_limit` (`2`/`8` vs `5`), `initial_max_streams_bidi` (`8`/`4` vs `1,024`), `disable_active_migration`, `min_ack_delay`, and GREASE param. |
| T3 | Open | Spec 01 §5.1 rule 8 (TLS 1.3 cipher suites) | `src/quic/tls/{wire,server_wire,keyschedule}.zig` | Supports `TLS_AES_128_GCM_SHA256` (`0x1301`); `TLS_AES_256_GCM_SHA384` (`0x1302`) and `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) are not yet implemented. |
| T4 | **FIXED** | Spec 02 §4.1 receiver rule 1 (`Control` len bounds) | `src/p2p/v2/exchange/control.zig` | `len == 0` and `len > 16_384` now close with `close_neutral` (`0`). |
| T5 | **FIXED** | Spec 02 §4.4 checks 7/9/10 & §10.1 | `src/p2p/v2/exchange/root.zig` | Bad stream preludes emit `reset_stream(sid, 2)` before neutral `close_connection(0)`. |
| T6 | **FIXED** | Spec 02 §8.3 header check order & §10.1 | `src/p2p/v2/exchange/root.zig` | `FrameReader.feed` enforces `message_type -> flags == 0 -> min_len -> reservation/sub -> frame_cap` and emits `reset_stream(sid, 2)` + neutral `close_connection(0)`. |
| T7 | **FIXED** | Spec 02 §7.4 rule 1 (Duplicate/colliding stream) | `src/p2p/v2/exchange/root.zig` | Duplicate/colliding inbound peer streams reset with `close_resource` (`1`). |

### Spec 03 — Discovery Reactor

| # | Status | Spec Reference | Ziggura Location | Resolution |
| :-: | :-: | :--- | :--- | :--- |
| D1 | **FIXED** | Spec 03 §6.5 (`H(requester, epoch)` disclosure hash) | `src/p2p/discovery/book.zig` | Switched to 8-byte output `Blake2b(64)`; `disclosure_window_hash` matches normative §6.5 test vector `6598621294292466246`. |
| D2 | **FIXED** | Spec 03 §2, §4.2, §6.4 (Clock skew & expiry) | `src/p2p/discovery/{book,session}.zig` | Honored ±300 s clock-skew tolerance and switched expiry predicates to `expires < now`. |
| D3 | **FIXED** | Spec 03 §5.4, §6.4 (Equivocation & confirmation) | `src/p2p/discovery/{book,session}.zig` | Equal-sequence equivocation keeps stored record silently (`kept_conflict`, no close); `ingest_hello` confirms only addresses matching peer connection IP; higher-seq replacement intersects confirmed addresses. |
| D4 | **FIXED** | Spec 03 §5.3, §5.4 (`Hello` check order & round completion) | `src/p2p/discovery/{book,session}.zig` | Enforced `author -> context (DISCO_CLOSE_7) -> byte-identical skip -> missing-key drop -> sig verify -> freshness -> book`; round completion requires peer `Hello` handling. |
| D5 | **FIXED** | Spec 03 §3, §4.5, §4.7, §5.1, §7.2 (Cadence & open cap) | `src/p2p/discovery/session.zig` | Raised per-peer open request cap to `2` (`REG_CLOSE_5` on `> 2`); cadence bucket exhaustion pauses inbound reading until refill instead of fault-closing. |
| D6 | **FIXED** | Spec 03 §4.8, §6.4 (`Services` grace & summary caching) | `src/p2p/discovery/session.zig` | Added 300 s skew grace (`now + 30 s`), stale-expiry clearing (`expires_at + 300 <= now`), and 8-entry summary caching including tag `1` and unknown/opaque tags. |
| D7 | **FIXED** | Spec 03 §6.10 (IPv6 transition folding) | `src/p2p/discovery/book.zig` | Folded `::ffff:0:0/96`, IPv4-compatible `::/96`, 6to4 `2002::/16`, Teredo `2001::/32`, and NAT64 `64:ff9b::/96` in `extract_v4`. |
| D8 | **FIXED** | Spec 03 §6.3 (Local service list) | `src/p2p/discovery/local.zig` | Sorted 5-service advertisement including `zakura.service_discovery.v1` with comptime order check (retains hardened 84-byte sealed binary sequence store). |

### Specs 04 & 05 — Header Sync v9 & Block Sync v3

| # | Status | Spec Reference | Ziggura Location | Resolution |
| :-: | :-: | :--- | :--- | :--- |
| S1 | **FIXED** | Spec 04 §4.1 (`Headers` & `TreeAuxRecordV1` validation) | `src/wire/v2/header_sync.zig`, `src/p2p/v2/exchange/headers.zig` | Validates header version (`>= 4`, bit 31 clear), Equihash solution CompactSize (`36`/`1344`), schema-1 height match, canonical Jubjub `Fq` / Pallas `Fp` roots (`HSYNC_CLOSE_5`), and network-specific NU5/NU6.3 empty-root rules (`HSYNC_CLOSE_6`). |
| S2 | **FIXED** | Spec 04 §4.3; Spec 02 Subscriptions (`REG_CLOSE_12/13/15/18`) | `src/p2p/v2/exchange/headers.zig` | Added bounded publisher tombstones (crossed `Grant`/`Close` tolerated, closed ID reuse rejected `REG_CLOSE_18`), exact `last_seq + 1` (`REG_CLOSE_12`), bounded Blake2b-64 sent-cursor ring (`REG_CLOSE_13`), and `granted + added - ack <= max` overflow check (`REG_CLOSE_15`). |
| S3 | **FIXED** | Spec 04 §4.4 rule 9 (First-page parent & draining checks) | `src/p2p/v2/exchange/headers.zig`, `src/p2p/v2/locator.zig` | Enforces `common_ancestor == target` on page 0 when `reached_target == true` (`HSYNC_CLOSE_13`), removed `external_tracking` bypass, and enforces full checks on draining pages in `locator.zig`. |
| S4 | **FIXED** | Spec 05 §4.5 rule 3 (`RangeUnavailable.count`) | `src/p2p/v2/exchange/blocks.zig` | Accepts legal partial `1 <= count <= requested_count`; rejects `0` and `> requested_count` (`BSYNC_CLOSE_12`). |
| S5 | **FIXED** | Spec 05 §3, §4.3 rules 4–5 (Per-range byte budget) | `src/p2p/v2/exchange/blocks.zig` | Tracks `max_response_bytes` (`B`) and cumulative reservation bytes on `ReqRange` (`BSYNC_CLOSE_14` / `REG_CLOSE_7`). |
| S6 | **FIXED** | Spec 05 §4.3 rule 3 & §9 inv. 3 (Hash matching) | `src/p2p/v2/exchange/{blocks,root}.zig` | Snapshots expected hashes on `ReqRange` at reservation time and retires Stream 6 neutrally (`reset_stream(sid, 0)`) on `UnexpectedBlockHash` without fault-closing the connection. |
| S7 | **FIXED** | Spec 05 §4.2 rule 3 (Responder 2× margin) | `src/p2p/v2/exchange/blocks.zig` | Raised responder commitment cap to `2 * max_serve_ranges = 16` (`REG_CLOSE_5` on `> 16`). |
| S8 | **FIXED** | Spec 05 §4.5 rule 4, §6.3 (`V2Engine` IBD) | `src/p2p/ibd/v2_scheduler.zig` | `on_range_unavailable` is non-fault (0 strikes, 50 ms avoidance); `pick_hedge_range` uses exclusive floor-watchdog revocation (single owner, 8 s cooldown). *(Note: `on_candidate_block` skips `parsed.inspect` on `.regtest` because `rules.epoch(.regtest, h)` hardcodes `.canopy` while full epoch-aware inspection runs in `host.accept_group`.)* |

### Specs 06 & 07 — Tx Relay v1 & Block Propagation v1 (BPv1)

| # | Status | Spec Reference | Ziggura Location | Resolution |
| :-: | :-: | :--- | :--- | :--- |
| R1 | **FIXED** | Spec 06 §4.3 rules 4–5, §7.2 (`RequestedTwice`/`TooManyRequests`) | `src/p2p/v2/relay/root.zig` | Closes with `close_resource` (`1`) instead of `close_neutral` (`0`). |
| R2 | **FIXED** | Spec 06 §5.2 (Crossed `Have` + `NotFound`) | `src/p2p/v2/relay/root.zig` | Re-queues `(id, req.reannounced_size)` into `pending` instead of dropping to `tried`. |
| R3 | **FIXED** | Spec 06 §5.7 (Readmitted stall flag reset) | `src/p2p/v2/relay/root.zig` | Clears `parked_until_ms` and `readmitted` on readmission / clean session end (one-shot readmission). |
| R4 | **FIXED** | Spec 06 §4.2 rules 3/5, §6.2 (Short ID, AIMD, size 0) | `src/wire/v2/tx_relay.zig`, `src/p2p/v2/relay/root.zig` | Added BLAKE2b personalization `"Zakura_TxShortId"` to `TxId.short_id`, decremented `window > 5` on `.already_present`, and stopped skipping `size == 0` so `Tx` triggers `RELAY_CLOSE_10`. |
| R5 | **FIXED** | Spec 07 §4.2 rules 2 & 4 (`HeaderMeta` dup & coding) | `src/p2p/propagation/{session,mesh}.zig` | Rejects duplicate `HeaderMeta` on the same session (`DuplicateHeaderMeta`) and validates `coding` in `Mesh.admit` before returning `.known`. |
| R6 | **FIXED** | Spec 07 §4.4 rule 2, §5.6 rule 3 (Control early records) | `src/p2p/propagation/session.zig` | Replaced single `early_done` with 64-entry `EarlyControlBuffer` storing both early `StripeDone` and `BlockDone` with normative eviction and replay. |
| R7 | **FIXED** | Spec 07 §4.3 sender rule 2 (`PULL_WINDOW = 64` parts) | `src/p2p/propagation/{wants,session}.zig` | Enforces `<= 64` total outstanding requested parts across live `Want`s. |
| R8 | **FIXED** | Spec 07 §5.10 (Two-strike 32 s+ stall policy) | `src/p2p/propagation/{session,wants}.zig` | Strike 1 pauses pulls for `30 s` without closing; strike 2 closes with `ResponseTimeout`. |
| R9 | **FIXED** | Spec 07 §5.7 (Dropped-metadata & retired allowances) | `src/p2p/propagation/{peer,mesh,session}.zig` | Added 344-unit shared dropped-metadata allowances (`+86`/height) and `top <= height + 32` retired counters. |

---

## 3. Unimplemented Spec Subsystems (Tracked Scope Gaps)

The following spec components are not yet implemented in Ziggura `main` and therefore have no production state machine to target in DST yet:

- **Spec 00 / 01 / 02**: Stream send priorities (`30`/`20`/`10`/`0`) and `unsent_low_watermark_bytes`; QUIC Retry token generation/verification, Version Negotiation, stateless reset, 1-RTT hello padding, keep-alive PING timer, HelloRetryRequest, RFC 9438 CUBIC (`loss.zig` uses NewReno), `hold_credit`, base32 `NodeId` text encoding; legacy TCP `p2pv2up` upgrade prelude; connection-scoped cadence buckets, reopen backoff, generic `StallPolicy`, per-host connection admission/eviction, peer memory budget accounting, and structured `CONN_CLOSE_*`/`REG_CLOSE_*` close-row latching.
- **Spec 03**: 10,000-entry book & 3-tier eviction; Settling/Closing sole-owner teardown & 2 s/8 s round timers; `"ZKDBOOK\x01"` persistence; bootstrap seed release dialer & 32,768-entry `(NodeId, IP)` anti-framing backoff.
- **Spec 04 / 05**: Post-target following & `SubscriptionSuperseded`, `TargetNotSelected`, schema 1 aux serving & repair lane, 4,000-header/16-target staging scheduler & BPv1 hold, `OPEN_WALKS` walk meter; BBR byte-window controller, 401-height commit window & 1.5 GiB look-ahead, 512 MiB serving bookkeeping / 24-job concurrency cap.
- **Spec 06 / 07**: Node-wide `WantedIds` cross-peer exclusive fetch claims, lead-session election, RTT-ranked staggered fan-out, tip-gated cooldown/ban tables; BPv1 multi-block concurrency (`4` vs `1`), Mainnet/Testnet header support (`mesh.zig` is modern Regtest), missing-parent pending metadata, data early-record buffering, and RTT/rate path sampling.
- **Spec 08 (Miner Mesh Overlay)**: Entire subsystem unimplemented (coinbase `"MR" 0x01` gateway outputs, recent-miner ranking, preferred places, ambiguity refusal, key-move tracking, `getminermeshinfo` RPC).
- **Spec 09 (Node Integration & Dual Stack)**: `SyncCoordinator` apply phases/epochs/fallback leases, full shared `BodyClaims` table with marks/watermarks, `p2pv2up` handoff deadline & fallback watchdog, and config/sequence-file migrations.
