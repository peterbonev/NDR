# HF-X NDR V11.8 — Concurrent receive-time indexing and safe slot recycling

**Qualification status:** offline C11 reference prototype. This is **not** a qualified live production detector and no independent ground-truth recall/FPR is claimed.

## Design contract

Capture, chronological sorting and analysis run simultaneously as independent worker pools. They exchange **preallocated packet slots**, claimed and published via C11 atomics; there are no FIFO interstage work queues, mutexes, dispatchers or application-level schedulers. OS thread scheduling still applies.

Each packet has both `CLOCK_REALTIME` UTC nanoseconds and `CLOCK_MONOTONIC` nanoseconds stamped by the capture worker, plus the original PCAP timestamp as evidence. Packet identity includes run nonce, timestamp, source/destination IP+port, IP protocol, capture source, and a unique ingestion sequence. A shared IP/port tuple is **not** a unique packet identity by itself.

V11.8 replaces the V11.7 per-shard full bitmap sorter with a sparse, fixed-size **64-second receive-time wheel**, consisting of per-second buckets, per-bucket slot bitsets and two-level nonempty-word summary bits. A producer publishes a slot only after writing its directory metadata; each of the two independent sorter tracks claims its own right to analyze that slot. The last completed analysis track performs a single CAS `CAP_LIVE -> CAP_RETIRING` and safely retires the slot. There is no per-packet heap allocation.

A bucket is eligible for epoch reuse only when active packet references, capture writers and sorter readers are all zero. It can never roll to an older epoch. Conflicts take the independently accounted fallback bitmap path; no data is silently overwritten. Both wheel and fallback candidates are merged by timestamp, and the 1,024 *earliest eligible* references are selected for each batch rather than the first 1,024 physical slot IDs. Diagnostic `--sort-clock capture` uses fallback indexing because historical PCAP times are not correlated to local receive time.

Immediate (pre-sort) per-service rate monitoring is retained from V11.7. G01/G02/G04 **experimental** rate triggers are disabled by default; after an experimental alarm only the affected scope switches to read-only header-prefix monitoring. Incident durations are observed intervals, not guaranteed attack ends. Other services continue through normal offline frame reads. The Linux receive path remains prefix-only in both modes and has **not** been qualified against a real physical NIC.

## Build and tests

```sh
make test
NDR_BIN=$PWD/build/ndr_live_pools_ubsan python3 -m unittest discover -s tests -v
# Offline corpus test requires the original 15 PCAPs and the V11.2 manifest:
python3 tests/run_real_v11_8.py
```

## Local read-only experiments

```sh
./build/ndr_live_pools --pcap /path/to/amp.UDP.DNSANY.pcap \
  --slots 262144 --shards 2 --reorder-ms 0 \
  --rate-clock capture --test-alarm-pps 1000 > local_diagnostic.json

# Default watermarks are 10,000ms and 15,000ms; no experimental alarm by default:
./build/ndr_live_pools --pcap /path/to/trace.pcap --slots 262144 --shards 2 \
  > local_diagnostic.json
```

The local offline diagnostic JSON contains a small packet-ID sample with real endpoints. Keep it private; published real-capture reports contain aggregate counts only. **Never replay PCAPs via the kernel networking stack.**

## Evidence and known limits

- 26/26 native tests and 26/26 UBSan tests passed.
- 15/15 real captures, 615,437 packet records, both tracks reconcile, zero offline pool drops and zero observed ordering regressions in the 0/5ms diagnostic runs.
- 615,437/615,437 wheel assignments, zero fallback uses in the actual 15 captures. Unit tests deliberately force bucket reuse, reader/writer conflicts, stale-epoch rejection and fallback.
- Diagnostic time-wheel word scans are fewer than the earlier full bitmap scans on the same SYN-flood trace. This is **not** a physical-NIC throughput benchmark or formal lock-free proof.
- Per-shard event-time sorting is not a single globally ordered stream. A late packet beyond the reorder watermark can still be counted out of order. Under slot/scope exhaustion explicit coverage loss remains possible.
- Fixed 64-second packet-reference wheel is **not** a 600-second per-service statistics store. Long-term service counters, high-fanout fallbacks and HyperROOT persistent publication are separate remaining tasks.
- No independently labeled attack/benign windows, calibrated detection thresholds, full L7 parser or schema-9 SSM training; all remain gated.
- Live `AF_PACKET` socket capture, drop accounting, NIC fanout and measured sustained throughput remain unverified in this environment. Physical NIC qualification must run locally.

See `REPORT_V11_8.md` and `reports/real_corpus_15_v11_8.json`.
