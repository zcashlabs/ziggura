# Ziggura v2 P2P Specification Conformance & DST Proptest Matrix

> **Spec Baseline:** [`zakura-core/zakura#3035`](https://github.com/zakura-core/zakura/pull/3035) (`3b076b28382274c4fc25a1ac7eca22b99ffc78c7`, targeting Zakura `v1.10.1` / `f4df2a7e43`).
> **DST Suite Location:** `src/sim/p2p/{root,transport,discovery,sync,relay}.zig` (`ziggura proptest <seed> <cases> p2p`).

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
- **TigerStyle compliance**: All files pass `tools/lint/style.zig` (`<= 70` lines/fn, `<= 100` columns/line, `>= 2` `assert()`/fn, zero recursion, zero `while (true)`, strict 17-layer DAG, `zig fmt --check`) and `tools/lint/stack_check.py` (`< 192 KiB` Debug stack frames).
- **Detector verification**: Every one of the 32 `Fault` modes is verified to trigger `error.PropertyFailed` with its exact expected `FailureClass` and replay identically at `cases = 1`.

---

## 2. Discovered Spec Compliance Gaps in Ziggura Production Code

Auditing Ziggura's current `main` (`cefe26c`) against normative `MUST` / `MUST NOT` rules in Specs `00`–`09` identified the following concrete compliance bugs in implemented code. Each item is tracked here for follow-up remediation PRs.

### Specs 00, 01, 02 — Registry, QUIC Transport, PQ Identity, Handshake & Regulation

| # | Spec Reference | Ziggura Location | Divergence |
| :-: | :--- | :--- | :--- |
| T1 | Spec 01 §4.7, §9.1 (`MAX_EARLIER_NODE_IDS = 30`) | `src/quic/tls/auth.zig:57` | Sets `max_earlier_node_ids = 31` instead of `30` (with `s >= 2` signing tags, at most `32 - 2 = 30` earlier IDs exist). |
| T2 | Spec 01 §3.3, §6.7; Spec 02 §5.3 rule 3 | `src/quic/transport.zig:38,83-92`, `src/quic/params.zig:206,216`, `src/p2p/v2/exchange/control.zig:22` | `idle_timeout_us` is `15_000 ms` (spec `150_000 ms`); control timeout is `120_000 ms` (spec `149_999 ms`); `max_udp_payload_size` defaults to `65_527` (spec `1_472`); `active_connection_id_limit` is `2`/`8` (spec `5`); `initial_max_streams_bidi` is `8`/`4` (spec `1_024`); server sets `disable_active_migration`; omits `min_ack_delay` (`0xff04de1b`) and GREASE transport param. |
| T3 | Spec 01 §5.1 rule 8 (TLS 1.3 cipher suites) | `src/quic/tls/wire.zig:446-447`, `server_wire.zig:118,155`, `keyschedule.zig:27` | Supports only `TLS_AES_128_GCM_SHA256` (`0x1301`); omits `TLS_AES_256_GCM_SHA384` (`0x1302`) and `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`). |
| T4 | Spec 02 §4.1 receiver rule 1 (`Control` len bounds) | `src/p2p/v2/exchange/control.zig:512-514` | Closes on `len == 0` or `len > 16_384` with `close_oversize` (`4`) instead of `close_neutral` (`0`). |
| T5 | Spec 02 §4.4 checks 7/9/10 & §10.1 | `src/p2p/v2/exchange/root.zig:783-803` | Prelude rejections (`request_id != null` on persistent stream, `max_frame_bytes <= 8`, responder opening initiator-only stream) close with `close_bad_prelude` (`2`) instead of `reset_stream(id, 2)` + neutral close `0`. |
| T6 | Spec 02 §8.3 header check order & §10.1 | `src/p2p/v2/exchange/root.zig:191-200,886-892,937-943` | Checks frame cap before `flags != 0` and before unknown `message_type` / `payload_len < min`; closes with `4`/`2` instead of `reset_stream(id, 2)` + neutral close `0`. |
| T7 | Spec 02 §7.4 rule 1 (Duplicate/colliding stream) | `src/p2p/v2/exchange/root.zig:828-834,847-855` | Resets colliding/duplicate peer streams with code `0` instead of `1` (`resource`). |

### Spec 03 — Discovery Reactor

| # | Spec Reference | Ziggura Location | Divergence |
| :-: | :--- | :--- | :--- |
| D1 | Spec 03 §6.5 (`H(requester, epoch)` disclosure hash) | `src/p2p/discovery/book.zig:680-690` | Uses `Blake2b256` truncated to 8 B instead of 8-byte output BLAKE2b (`Blake2b(64)`), diverging from the normative §6.5 test vector `6598621294292466246`. |
| D2 | Spec 03 §2, §4.2, §6.4 (Clock skew & expiry) | `src/p2p/discovery/book.zig:307,321,393-398,454,480,514,544,601`, `session.zig:1052,1128` | Overrides `record.zig`'s ±300 s skew tolerance, rejecting `now - 300 <= expires <= now` and `now + 86400 < expires <= now + 86700`; uses `expires <= now` instead of `expires < now`. |
| D3 | Spec 03 §5.4, §6.4 (Equivocation & confirmation) | `src/p2p/discovery/book.zig:279,453-455,603-606`, `session.zig:739-756` | Returns `SequenceConflict` and closes session on equal-sequence equivocation (spec keeps stored record without penalty); `ingest_hello` confirms all listed addresses instead of only the peer's connection IP; expired replacement drops confirmation instead of intersecting confirmed addresses. |
| D4 | Spec 03 §5.3, §5.4 (`Hello` check order & round completion) | `src/p2p/discovery/session.zig:725-761,835,956` | Drops missing-key records before network/chain/protocol check (wrong network + missing key must close `DISCO_CLOSE_7`); runs signature verification before context checks and does not skip verification for byte-identical stored records; sets `exchange_complete = true` without requiring peer `Hello`. |
| D5 | Spec 03 §3, §4.5, §4.7, §5.1, §7.2 (Cadence & open cap) | `src/p2p/discovery/session.zig:720-722,772-777,888-893` | Closes on cadence exhaustion instead of pausing reader until token refill; allows only 1 queued `GetPeers`/`GetServices` reply instead of 2 (`REG_CLOSE_5` only on `> 2`). |
| D6 | Spec 03 §4.8, §6.4 (`Services` grace & summary caching) | `src/p2p/discovery/session.zig:958-979` | Ignores `Services` with `expires_at <= now` without 300 s skew grace (`now + 30 s`) and without clearing `cached_peer_summaries` on `expires_at + 300 <= now`; drops unknown/opaque summary tags and tag `1` instead of caching up to 8 summaries. |
| D7 | Spec 03 §6.10 (IPv6 transition folding) | `src/p2p/discovery/book.zig:714-790` | `extract_v4` only unwraps `::ffff:0:0/96`; omits IPv4-compatible (`::/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and NAT64 (`64:ff9b::/96`) folding. |
| D8 | Spec 03 §6.3, §6.8 (Local record & sequence file) | `src/p2p/discovery/local.zig:40-45,267-276,296-333` | Omits `zakura.service_discovery.v1` and emits unsorted service list; uses Unix seconds instead of nanoseconds; stores custom 84-byte binary file instead of decimal text `<network>.<NodeId>.zakura-discovery-sequence`. |

### Specs 04 & 05 — Header Sync v9 & Block Sync v3

| # | Spec Reference | Ziggura Location | Divergence |
| :-: | :--- | :--- | :--- |
| S1 | Spec 04 §4.1 (`Headers` & `TreeAuxRecordV1` validation) | `src/wire/v2/header_sync.zig:627-674` | Wire decode skips header version (`>= 4`, bit 31 clear) and Equihash solution CompactSize (`1344`/`36`); schema 1 omits canonical Jubjub/Pallas field element checks (`HSYNC_CLOSE_5`), record height-vs-header matching, and pre-NU5/NU6.3 default-root checks (`HSYNC_CLOSE_6`). |
| S2 | Spec 04 §4.3; Spec 02 Subscriptions (`REG_CLOSE_12/13/15/18`) | `src/p2p/v2/exchange/headers.zig:666-763` | No publisher tombstone after termination (crossed `Grant`/`Close` faults `NoLiveSubscription`; closed IDs can be reused instead of `REG_CLOSE_18`); `update_sequence <= last_seq` allows sequence gaps instead of exact `last_seq + 1` (`REG_CLOSE_12`); no 4,096-entry sent cursor ring or `acknowledged` validation (`REG_CLOSE_13`); credit overflow ignores unacknowledged credit (`REG_CLOSE_15`). |
| S3 | Spec 04 §4.4 rule 9 (First-page parent when `locator == target`) | `src/p2p/v2/exchange/headers.zig:886,941-953`, `src/p2p/v2/locator.zig:698-715` | Accepts any locator as page 0 parent when `reached_target == true` instead of requiring `common_ancestor == target` (`HSYNC_CLOSE_13`); `external_tracking` bypasses parent/linkage/marker checks; `locator.zig` skips credit/parent/linkage checks on draining pages. |
| S4 | Spec 05 §4.5 rule 3 (`RangeUnavailable.count`) | `src/p2p/v2/exchange/blocks.zig:434` | Enforces `ending.count == req.requested_count`, rejecting legal partial `1 <= count < requested_count` (`BSYNC_CLOSE_12` only forbids `count > requested_count`). |
| S5 | Spec 05 §3, §4.3 rules 4–5 (Per-range byte budget) | `src/p2p/v2/exchange/blocks.zig:75-80,348-369` | `ReqRange` does not track peer `max_response_bytes` or accumulate received block bytes (`BSYNC_CLOSE_14` / `REG_CLOSE_7`). |
| S6 | Spec 05 §4.3 rule 3 & §9 inv. 3 (Hash matching) | `src/p2p/v2/exchange/blocks.zig:371-397`, `src/p2p/v2/exchange/root.zig:951-957` | Does not snapshot expected hashes at reservation time; falls back to `any_open` without a hash source; closes whole connection with `close_bad_prelude` on mismatch instead of neutral session retirement + peer deferral. |
| S7 | Spec 05 §4.2 rule 3 (Responder 2× margin) | `src/p2p/v2/exchange/blocks.zig:276` | Rejects above `1×` `max_serve_ranges` (`8`) instead of serving `1×..=2×` and faulting only above `2×` (`REG_CLOSE_5`). |
| S8 | Spec 05 §4.5 rule 4, §6.3, §4.3 rules 7–8 (`V2Engine` IBD) | `src/p2p/ibd/v2_scheduler.zig:696-724,807,882,897` | `on_range_unavailable` charges strikes and disconnects after 3 occurrences (spec treats `RangeUnavailable` as non-fault); `pick_hedge_range` duplicates requests across 2 peers instead of floor-watchdog revocation; `on_candidate_block` skips `parsed.inspect` on `.regtest`. |

### Specs 06 & 07 — Tx Relay v1 & Block Propagation v1 (BPv1)

| # | Spec Reference | Ziggura Location | Divergence |
| :-: | :--- | :--- | :--- |
| R1 | Spec 06 §4.3 rules 4–5, §7.2 (`RequestedTwice`/`TooManyRequests`) | `src/p2p/v2/relay/root.zig:1105,1110` | Closes with `close_neutral` (`0`) instead of `close_resource` (`1`). |
| R2 | Spec 06 §5.2 (Crossed `Have` + `NotFound`) | `src/p2p/v2/relay/root.zig:1142-1160,1202-1207` | Records `req.reannounced` + `req.reannounced_size` during in-flight `GetTxs`, but `handle_not_found` drops it instead of re-queueing `(id, reannounced_size)`. |
| R3 | Spec 06 §5.7 (Readmitted stall flag reset) | `src/p2p/v2/relay/root.zig:446-448` | Never clears `parked_until_ms` or `readmitted` after a clean session end, leaving readmission permanent. |
| R4 | Spec 06 §4.2 rules 3/5, §6.2 (Minor policy & short ID) | `src/p2p/v2/relay/root.zig:612,1209`, `src/wire/v2/tx_relay.zig:196-208` | Skips `size == 0` instead of fetching + closing `RELAY_CLOSE_10`; omits `window > 5` decrement on `.already_present`; `TxId.short_id` omits BLAKE2b personalization `Zakura_TxShortId`. |
| R5 | Spec 07 §4.2 rules 2 & 4 (`HeaderMeta` dup & coding) | `src/p2p/propagation/session.zig:220-227`, `src/p2p/propagation/mesh.zig:236` | Never rejects duplicate `HeaderMeta` on the same session (`v.header_received`); `mesh.zig` returns `.known` before validating `coding`. |
| R6 | Spec 07 §4.4 rule 2, §5.6 rule 3 (Control early records) | `src/p2p/propagation/session.zig:183,189` | Buffers only a single `early_done: ?c.Hash` for `BlockDone` (spec: 64 entries) and silently drops early `StripeDone`. |
| R7 | Spec 07 §4.3 sender rule 2 (`PULL_WINDOW = 64` parts) | `src/p2p/propagation/wants.zig:247` | Bounds `count < 64` live `Want` records rather than `<= 64` total outstanding requested parts across live `Want`s. |
| R8 | Spec 07 §5.10 (Two-strike 32 s+ stall policy) | `src/p2p/propagation/session.zig:159` | Closes connection on first 8 s+ deadline instead of pausing pulls for 30 s on strike 1. |
| R9 | Spec 07 §5.7 (Dropped-metadata & retired allowances) | `src/p2p/propagation/peer.zig:117-126` | Caps per-view drops at `86` in a 16-view ring rather than a shared 344-unit dropped-metadata allowance (+86/height) and `top <= height + 32` retired counters. |

---

## 3. Unimplemented Spec Subsystems (Tracked Scope Gaps)

The following spec components are not yet implemented in Ziggura `main` and therefore have no production state machine to target in DST yet:

- **Spec 00 / 01 / 02**: Stream send priorities (`30`/`20`/`10`/`0`) and `unsent_low_watermark_bytes`; QUIC Retry token generation/verification, Version Negotiation, stateless reset, 1-RTT hello padding, keep-alive PING timer, HelloRetryRequest, RFC 9438 CUBIC (`loss.zig` uses NewReno), `hold_credit`, base32 `NodeId` text encoding; legacy TCP `p2pv2up` upgrade prelude; connection-scoped cadence buckets, reopen backoff, generic `StallPolicy`, per-host connection admission/eviction, peer memory budget accounting, and structured `CONN_CLOSE_*`/`REG_CLOSE_*` close-row latching.
- **Spec 03**: 10,000-entry book & 3-tier eviction; Settling/Closing sole-owner teardown & 2 s/8 s round timers; `"ZKDBOOK\x01"` persistence; bootstrap seed release dialer & 32,768-entry `(NodeId, IP)` anti-framing backoff.
- **Spec 04 / 05**: Post-target following & `SubscriptionSuperseded`, `TargetNotSelected`, schema 1 aux serving & repair lane, 4,000-header/16-target staging scheduler & BPv1 hold, `OPEN_WALKS` walk meter; BBR byte-window controller, 401-height commit window & 1.5 GiB look-ahead, 512 MiB serving bookkeeping / 24-job concurrency cap.
- **Spec 06 / 07**: Node-wide `WantedIds` cross-peer exclusive fetch claims, lead-session election, RTT-ranked staggered fan-out, tip-gated cooldown/ban tables; BPv1 multi-block concurrency (`4` vs `1`), Mainnet/Testnet header support (`mesh.zig` is modern Regtest), missing-parent pending metadata, data early-record buffering, and RTT/rate path sampling.
- **Spec 08 (Miner Mesh Overlay)**: Entire subsystem unimplemented (coinbase `"MR" 0x01` gateway outputs, recent-miner ranking, preferred places, ambiguity refusal, key-move tracking, `getminermeshinfo` RPC).
- **Spec 09 (Node Integration & Dual Stack)**: `SyncCoordinator` apply phases/epochs/fallback leases, full shared `BodyClaims` table with marks/watermarks, `p2pv2up` handoff deadline & fallback watchdog, and config/sequence-file migrations.
