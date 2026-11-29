# HF-X NDR V11.9 — Lock-free high-fanout evidence + 600s history

**Qualification:** CPU-only, C11, offline packet-data regression reference. Do not treat experimental test alarms as proven attacks. No schema-9 SSM is trained; no HyperROOT persistence is claimed. Physical NIC capture remains unqualified.

## Architecture

This version extends V11.8 without replacing the independent concurrent capture, time-bucket sorter, and 10s/15s analyzer pools. The capture workers assign **local realtime + local monotonic timestamps**, original capture time (separately), and a unique per-run sequence plus endpoint identity to every admitted packet. They immediately perform bounded header-based attack-state monitoring and the new statistical-history updates. Sorter/analysis worker pools run independently; no application-level scheduler, FIFO stage queue, mutex, mmap, or kernel-network replay is used.

The new history comprises:

- Fixed **512 host + protocol scopes** and **1,024 exact destination-port service scopes**, each 8-way set associative and backed by 617 one-second buckets. Slots may be reused after a 632+ second inactivity period, with atomic combined state/refcount guarding against use-after-recycle.
- **1/5/10/60/600-second statistical windows**, computed from retained per-second packet, wire-byte, TCP SYN/SYN-ACK/RST and fragmentation counters. Retention uses 617 physical buckets to accommodate at least the 600-second window plus the 15-second lateness policy.
- **HLL64 approximate distinct destination-port count** per destination host/protocol over the most recent 600s; the estimator has considerable statistical uncertainty, is not a detection verdict, and does not identify individual attacking IPs.
- **Parent-first accounting:** valid packet contributes to destination-host/protocol history even when the exact-service key cannot be allocated. Exact-service omissions, registration races, late buckets and epoch contention are all separate counters; they are not silently treated as successful attribution.
- **No per-packet heap allocation, no lock-based handoff, no model inference in the fast path.** CAS contention can result in an explicitly counted statistical miss rather than blocking capture.
- For live mode, rolling queries are anchored to the current local monotonic clock. For offline experiments only, `--history-clock capture` uses original PCAP timestamps; independent input files should not be assumed to share the same timeline.

The local 64-second in-flight packet wheel remains distinct from this 617-second **statistics-only** ring. Post-alarm header-only collection remains attack-scope-specific, and experimental alarm endpoints are not ground-truth attack starts/stops.

## Build and regression

```sh
make test
./build/ndr_live_pools --pcap /path/to/your.pcap --slots 32768 --reorder-ms 0 \
  --history-clock capture > local_sensitive_observations.json
```

The binary's full JSON output contains sample packet identities including source and destination IP addresses; treat it as private. The committed reproducible reports are aggregated and redacted. The tests synthesize small local PCAPs and **never transmit, replay or execute payloads**.

The full 15-capture runner requires the original user-provided files in `/mnt/data` plus `/mnt/data/hfx_ndr_v11_2_real/capture_summary.csv` for counts; these are intentionally not committed:

```sh
python3 tools/run_real_v11_9.py
```

For source-independent tests, `make test` requires only the code in this directory, a POSIX C11 compiler with `pthread`, and Python 3.

## Important constraints

1. V11.9 does not implement a production-qualified attack detector or an independent benign/malicious ground-truth evaluator; do not infer recall, FPR or training labels from filename hints.
2. At 1,024 exact service scopes, a high-fanout capture *will* generate exact-service attribution gaps; parent-host history remains valid when admitted. If a parent host table also saturates, its misses are explicit and a future protected-host configuration must prioritize it.
3. HLL64 is a probabilistic port-cardinality estimate (rough standard error ≈ 13%). It must not be used by itself to trigger attack alarms.
4. Capture arrivals within one second can be observed in different scheduling orders; the historical receive-time wheel and two watermarks govern chronological evidence. Packet capture timestamp order is a separate offline diagnostic.
5. Live AF_PACKET permission, NIC packet loss, sustained throughput, false positives and HyperROOT append-only event publication remain unqualified or unimplemented.
6. No GitHub Actions are used.
