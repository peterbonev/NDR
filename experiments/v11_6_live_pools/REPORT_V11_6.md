# HF-X NDR V11.6 verification report — 2026-11-29

## Implementation

Implemented separate C11/POSIX capture, sorter and analyzer thread pools with shared preallocated record slots and two independent 10s/15s tracks. Interstage transfer uses C11 atomic CAS state transitions, not a mutex, FIFO queue or dispatcher. A composite packet ID contains host receive UTC, protocol, endpoints, capture source, unique source-run nonce and ingestion sequence. Local monotonic time is the live sorting clock; original PCAP event time is optional **offline only**.

## Tests performed here

* `make`: GCC C11 strict warning build PASS.
* `make ubsan`: undefined behavior sanitizer build PASS.
* `python3 -m unittest discover -s tests`: 10/10 PASS including repeated packet tuples, two capture workers overlapping two sort and two analysis tracks, default 10s/15s, controlled retrospective 10s vs 15s difference, invalid/truncated PCAP handling, forced pool saturation with nonzero exit, UBSan and repeated concurrent stress.
* All 15 uploaded captures: 615,437 packet records accepted, both tracks reconcile per-file source packet counts, no slot losses in diagnostic 0/5ms benchmark. No PCAP files distributed.
* One CAIDA capture: 166,448 packets accepted with default 10s/15s watermarks **using original PCAP event timestamps**, no pool drops, no ordering regressions, overlap of capture/sort/analysis observed.
* Live AF_PACKET loopback smoke test: **HOLD** — socket creation denied `Operation not permitted` (CAP_NET_RAW unavailable). No claim of live NIC qualification.

## Scientific limits

The 15-file diagnostic 0/5ms test proves concurrency and packet accounting, **not** effectiveness of 10s/15s at handling real NIC jitter. The controlled 10s-vs-15s test is an offline source-event-time experiment. There are no independent attack labels; recall and false-positive rates remain unknown. The reference scanner uses only header prefixes, so previous V11.5 full-inspection-to-header-only incident lifecycle is not yet integrated. It is inappropriate to call this the final production HF-X detector or to train schema-9 from this alone.

## No GitHub Actions

All tests were run in the current local execution environment. No GitHub Actions workflow was added.
