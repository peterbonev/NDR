# HF-X NDR V11.8 — Reproducible local qualification report

Date: 2026-11-29. Scope: bounded C11 receive-time indexing, race-safe slot retirement and existing per-scope experimental alarm lifecycle. No third-party raw PCAPs are republished.

## Changes implemented

1. A fixed-size 64 × 1-second receive-monotonic-time index per analysis shard with sparse data-word and summary bitsets. The directory is initialized at startup, not allocated per packet.
2. A nonblocking bucket-epoch acquire/retire protocol with atomic active-packet, writer and sorter-reader counts. Reclamation uses an epoch transition marker only after readers/writers/active slots reach zero; stale timestamps cannot move an epoch backward. A failed acquire uses an explicitly accounted bitmap fallback.
3. Slot publication completes directory metadata before exposing `CAP_LIVE`. The **single successful** CAS `CAP_LIVE` → `CAP_RETIRING` guarantees that concurrent analyzer completion cannot double-free a slot.
4. Earliest-first bounded batch selection across the active time bucket and fallback entries, with up to 1,024 references per sorted batch. This avoids arbitrary slot-index order across batches.
5. Atomic per-track per-shard pending counts replace the O(slots/64) analyzer end-of-run scan.
6. Existing V11.7 immediate experimental G01/G02/G04 alarm and attack-scoped header-only processing remain active where enabled; neither becomes a scientifically qualified detector.

## Tests performed

| Test category | Result |
|---|---|
| Native C11 regression suite | 26/26 PASS |
| UBSan regression suite (same tests using sanitizer binary) | 26/26 PASS |
| 15 uploaded packet captures | 15/15 PASS |
| Packets from source manifests | 615,437 |
| Packets independently counted by each analysis track | 615,437 each |
| Time-wheel assignments | 615,437 |
| Fallback assignments in corpus | 0 |
| Pool drops in corpus | 0 |
| Observed per-shard out-of-order results, diagnostic 0/5ms | 0 in both tracks |
| Offline post-alarm header-prefix records | 94,011 |
| Experimental alarm openings | 15 |
| Bytes skipped after experimental alarms | 33,457,234 |
| Twelve consecutive repeated SYN-flood runs | 12/12, 37,841 packet records each; zero drops/regressions |

The normal and sanitizer regression suites explicitly cover epoch rollover after 64 seconds, reader/writer ownership protection, rejection of stale epoch publication, fallback when the wheel collides, more than one 1,024-packet batch, slot-pool saturation, duplicate endpoint identities, alarm recovery, concurrent capture and malformed PCAPs.

Three representative files also passed the default 10s/15s watermark setting: spoofed SYN flood (37,841 packets), mixed UDP amplification (29,462), and the first CAIDA segment (166,448). No dropped packets or ordering regressions were observed; this is **offline EOF-flush** qualification, not measurement of NIC delivery jitter or a sustained 15-second online reorder backlog.

## Indexing-work comparison (uncontrolled diagnostic)

The earlier V11.7 and V11.8 binaries were compiled locally and each processed the same `pkt.TCP.synflood.spoofed.pcap` using the same 262,144-slot, 2-shard, 0/5ms diagnostic settings. Three repetitions were recorded per version.

- V11.7: approximately **1,398,682 full bitmap-word scans** in one run.
- V11.8: **0 fallback bitmap scans**, approximately **36,714 occupied wheel data-word reads** in one run.

These are *different types of indexing operations*, not a mathematically equivalent CPU instruction count. Runtime noise, build differences and lack of NIC traffic mean that no sustained-packets/s performance claim is justified.

## Scientific admission and limitations

- The original captures provide packet evidence, not independently signed packet-aligned benign/malicious truth. Experimental rate alarms are not detection recall or false-positive rates.
- The 64-second directory contains *in-flight packet references*, not a full 600-second packet or per-service history.
- Only per-shard chronological ordering is provided; global cross-shard ordering is not implemented. Packet lateness beyond watermarks remains possible and must be recorded.
- The live `AF_PACKET` reader still acquires bounded prefixes even in normal mode. There is no authenticated payload parser, fully measured end-to-end live attack detector, NIC loss qualification, or production-ready incident closure signal.
- Per-service 32,768-scope monitor saturation is still possible, and high-fanout overflow is reported but not yet handled by a hierarchy of host/port-distribution aggregates.
- No CUDA/ML training, network replay, scheduling loop, GitHub Actions or HyperROOT persistent publication is introduced.

Next gate: bounded high-fanout service statistics and a true 600-second per-service evidence arena, followed by independently labeled G01/G02/G04 verdict qualification; evaluate schema-9 SSM only for verified deterministic misses.
