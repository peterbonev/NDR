# HF-X NDR V11.18 — Generation-safe payload references for concurrent L7

**Status: offline integration PASS for tested cases; physical-NIC L7 qualification DEFERRED.**

V11.18 extends V11.17's sorted TCP/HTTP1 pipeline with an in-memory frame-reference option. It preserves the packet metadata slots, 64-second time wheel, two independent sort tracks, per-shard single-writer L7 analysis, immediate attack monitors, authenticated cold control path and append-only evidence staging. No packet replay, kernel network-stack emulation, custom scheduler, FIFO interstage queue, database or `mmap`.

## Commands

```sh
make all ubsan integration_build test_frame_pool test_ipc test_root test_claim test_mailbox test_proof
python3 tools/integration_v11_18.py --root /path/to/15-capture-corpus

# Original immutable classic-PCAP reference mode (V11.17 behavior):
./build/ndr_live_pools --pcap sample.pcap --l7 --sort-clock capture \
  --reorder-ms 3600000 --slots 8192

# Exercise the SAME live-memory reader/leases without a physical NIC:
./build/ndr_live_pools --pcap sample.pcap --l7-memory --frame-slots 512 \
  --sort-clock receive --reorder-ms 0 --slots 8192

# Capability-dependent live mode, NOT YET QUALIFIED; do not use as proof of NIC readiness:
./build/ndr_live_pools --iface eth0 --l7-memory --frame-slots 512 \
  --seconds 10 --capture-workers 2 --slots 16384
```

`--l7-memory` enables L7 and uses the same generation-safe frame pool for offline PCAP input and for the AF_PACKET receive path. Plain `--l7` with `--iface` stays explicitly rejected. The synthetic PCAP tests exercise the live-memory path but do not validate AF_PACKET delivery or NIC capture losses.

## Fixed-sized frame pool and lifetime rules

- C11 CAS slot admission; default 512 frame blocks × 65,536 bytes (~32 MiB), selectable 1–4096 blocks; no per-packet heap allocation. Original payload is copied once from the capture scratch buffer to the immutable block; metadata sorting does not copy payloads.
- 63-bit nonnegative token = `[35-bit generation | 12-bit slot | 16-bit offset]`. Each block's generation increments on reuse. Generations cannot wrap: exhausted blocks become unavailable, with explicit admission misses.
- Capture retains one reference until both analysis tracks retire the packet metadata slot. The single-writer TCP/HTTP analyzer takes additional references for out-of-order segments, last-delivered overlap checks and IP fragments, releasing them on completion, session reset, quarantine or shutdown.
- Virtual read-only frame references are presented to the existing L7 parser through a bounded reader; file-backed PCAP `pread` remains supported. A stale token never reads a recycled block. No packet payload is passed to the OS network stack.
- Pool pressure, missing payload, oversized frames and incomplete fragments produce explicit L7 HOLD evidence. **`pool_drops` measures packet metadata loss; `reference_gaps` is a separate L7 completeness counter.** Do not misinterpret a reference gap as an attack header-only alarm.
- Live receive currently peeks at most 256 header-prefix bytes to decide mode. The buffer may incidentally include application bytes, which are neither interpreted nor retained when an attack-scoped header-only alarm is active. Byte-perfect staged header peeking and physical NIC behavior remain unqualified.

## Tests and measurements

See `REPORT_V11_18.md`, `reports/v11_18_integration_gate.json`, and `reports/v11_18_real_subset.json`.

- 134/134 Python regression tests; C11 unit and UBSan frame-pool tests; AddressSanitizer frame-pool and WebDDoS memory-path checks.
- Inherited file-backed 15-PCAP corpus: 615,437 packets on both tracks; 286 HTTP requests, 271 responses, 269 matched, 819 TCP stateful sessions. All aggregate counts equal V11.17.
- Memory-backed WebDDoS sample: 3,104 packets, 186 requests, 186 responses, 186 matched; no reference gaps with 4,096 frame slots.
- Memory-backed high-cardinality benign-labelled sample with 4,096 frames: 19,820 **L7 reference gaps**, no packet metadata drops. This is intentionally a bounded-capacity failure test, not successful HTTP parity.
- Paced receive-clock fixture: 301 packets and 300 HTTP requests, 64 frame slots, both sort/analyze tracks overlapped capture, zero reference gaps.

**Not complete:** genuine PCAPNG binary, complete HTTP/2/HTTP/3/TLS/QUIC application decoding, full TCP evasion coverage, authoritative HyperROOT root absorption and independently labeled detection accuracy. Physical NIC testing must follow development/integration completeness, per the owner.
