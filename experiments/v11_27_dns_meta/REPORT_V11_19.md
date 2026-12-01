# V11.19 — high-speed memory pressure and sorted-slot correctness

## Verdict

**PASS — offline C11 regression and exercised integration. NOT READY for production NIC.**

This release found and fixed an existing cross-track retirement race. The two analysis threads previously each stored its own track status and loaded the other's status separately. The C11 memory model allows both cross-loads to observe a stale status, leaving a fully analyzed metadata slot in `CAP_LIVE` and its frame reference pinned. A 60-run stress reproduced one such error, and instrumented repeated tests identified a slot with `track0=2`, `track1=2`, `state=CAP_LIVE`, one outstanding frame lease. The corrected single acq_rel completion counter passed 5,000 paired completions in native and UBSan and 200 consecutive high-cardinality runs in the diagnostic phase without a reported leak.

## Implementation changes

1. `src/ndr_live_pools.c`: atomic completion counter with one retirement linearization point; shutdown now reports incomplete slots and errors. Packet IDs and ordering invariants are preserved.
2. `src/ndr_frame_pool.h`: atomic generation+lease word to prevent stale-token ABA; free-capacity counter and 64-word bitmap. At exhaustion a packet is rejected for L7 storage without an O(capacity) scan. Failing L7 retention never silently drops metadata. Explicit saturation and recovery counters.
3. `tools/ndr_pcapng_convert.c`: strict offline PCAPNG SHB/IDB/EPB converter with timestamp normalization, linked to the existing sorted TCP/HTTP engine via a separate classic-PCAP preprocessing step. This is **not** direct native-PCAPNG streaming support.
4. Added native concurrent retirement/pressure tests, negative converter tests, repeated real-capture saturation tests, and reproducible qualification script.

## Test evidence

| Test | Result |
|---|---|
| Python regression and integration tests | 145/145 PASS |
| Native and UBSan frame-pool pressure unit | PASS |
| Native and UBSan real slot-retirement race unit | 5,000 rounds each PASS |
| ASan+UBSan frame-pool stress unit | PASS |
| Real classic-PCAP corpus | 15/15, 615,437 packets on both sort tracks; metadata drops 0 |
| TCP and HTTP corpus parity vs V11.17 | 819 sessions, 286 requests, 271 responses, 269 pairs, unchanged |
| Memory-backed WebDDoS subset | 186 requests, 186 responses, 186 pairs; no reference gaps |
| Bounded 4,096-frame high-cardinality subset | 19,820 L7 reference gaps explicit, no metadata loss |
| Repeated high-cardinality capture | 100 runs, 2,772,500 packets, no unrecycled metadata slots |
| PCAPNG synthetic-container real-payload parity | 3 captures, 36,097 packets, request/response counts identical |
| Live AF_PACKET + physical NIC | DEFERRED per owner |

## Correctness distinction

- Full-pool fast rejection takes zero additional frame-bitmap scans in the 10,000-attempt unit case. This is a work-count property, not a measured real-world throughput gain.
- `remaining_live` is reported before final L7 teardown; a successful process exit confirms that remaining parser-held leases are returned. The `retirement` metadata counter is measured after both sort tracks complete.
- On saturation, L7 receives `PARTIAL_HOLD`; the 600-second host/service counters and packet metadata remain independently available.
- The repeated test is a concurrency/lifetime stress test, not a prolonged hardware traffic/load benchmark.

## Open architecture gates

- Direct native PCAPNG streaming in the concurrent reader, mixed timestamp/encapsulation conversions outside current strict profile; independent original PCAPNG corpus qualification.
- Authenticated proof root *absorption into the upstream HyperROOT persistent forest* (currently only signed root export and append-only staging).
- Encrypted L7 metadata and protocol-specific processing for TLS, HTTP/2, HTTP/3 and QUIC; unresolved TCP evasion techniques.
- Local hardware NIC qualification (capture/drop accounting, timestamps, sustained pressure) remains deferred until the offline architecture is integrated.
- Attested labeled benign/malicious service windows; production alarm accuracy unqualified. Automatic mitigation and schema-9 SSM remain disabled.
