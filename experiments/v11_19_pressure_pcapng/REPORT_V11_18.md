# HF-X NDR V11.18 — Frame-pool and sorted L7 integration report

## Verdict

**V11.18 generation-safe live-memory frame handling: PASS for native/UBSan, AddressSanitizer and the exercised offline integration cases.**

**End-to-end physical NIC capture / high-throughput qualification: NOT PERFORMED.** The `AF_PACKET --l7-memory` code path is built but requires local CAP_NET_RAW and suitable NIC capture/drop verification. This document does not assert live NIC readiness or attack classification accuracy.

## Architecture delta from V11.17

1. New `src/ndr_frame_pool.h` implements a bounded, preallocated frame block table with CAS states `FREE -> WRITING -> READY -> FREE`, atomic lease counts and 35-bit generation-bound offsets. No lock-based queue, `mmap`, database or scheduler.
2. `src/ndr_live_pools.c` supports `--l7-memory` and `--frame-slots`. Both offline PCAP and (when enabled locally) `AF_PACKET` can acquire full frames into the same pool. The capture worker peeks metadata, selects normal/full-frame versus post-alarm prefix acquisition, then stamps the packet with the existing local UTC/monotonic identity and sequence. Its metadata sort mechanism remains unchanged.
3. `src/ndr_tcp_http.h` routes read-only `pread` operations through a common abstract reader and pins out-of-order TCP segments and last-delivered references. It unpins on flush, close, reuse, quarantine or shutdown.
4. `src/ndr_ip_frag.h` retains separate leases for IPv4/IPv6 fragment components until completed, abandoned or quarantined. Extra reference-pinning errors were found and corrected by the final teardown test.
5. Missing frame references do not pretend to be post-alarm `header_only_skipped` packets. They increment `reference_gaps` and invalidate affected stream reconstruction; exact metadata packet accounting continues.
6. Existing time-wheel summary arrays are now explicitly freed on shutdown. Live frame references must all be released by the L7 engine; otherwise shutdown returns an error.

## Test evidence

| Test | Result |
|---|---|
| Inherited + new Python tests | **134/134 PASS** |
| Native frame pool unit | PASS |
| UBSan frame pool unit | PASS |
| ASan frame pool unit, leak detection | PASS |
| ASan memory-backed WebDDoS read path, leak detection | PASS |
| Control-enabled C11 executable | BUILD PASS |
| Offline 15-PCAP legacy L7 aggregate regression | 615,437 packets, 286 requests, 271 responses, 269 pairs |
| Compared to V11.17 baseline | All aggregate counts identical |
| Memory-backed WebDDoS sample, 4096 frame blocks | 3104 packets, 186 requests, 186 responses, 186 pairs, 0 reference gaps |
| Memory-backed DNS sample, 4096 blocks | 5268 packets, 0 TCP frames stored, 0 reference gaps |
| Memory-backed benign-labelled sample, 4096 blocks | 27725 packets, **19820 reference gaps**; HTTP incomplete by design |
| Paced receive-clock fixture, 64 blocks | 301 packets, 300 HTTP requests, 0 reference gaps; capture/sort/analyze overlap |
| Live AF_PACKET + physical NIC | DEFERRED |

No capture filename was treated as proof of attack. The nominally benign sample is merely a high-cardinality capacity stress case. These are aggregate offline observations, not throughput, false-positive or recall measurements.

## Critical boundaries

- `--iface --l7-memory` is compiled and connected, but the live socket path was not exercised end-to-end on an authorized physical NIC. A fixed-size prefix is used in the initial peek; this may copy incidental payload bytes even when no payload is interpreted after an alarm.
- The 65,536-byte frame-block limit rejects larger captures; this is a bounded partial-coverage condition, not silent truncation. Pool pressure does not drop the separate packet metadata record.
- The 35-bit reference generation has finite lifetime. It never wraps; an exhausted block is removed from service. Continuous high-pps longevity and restart policy require live measurements.
- Encryption, HTTP2/3 binary protocols, PCAPNG and upstream HyperROOT absorption remain distinct incomplete implementation tasks. The exported signed root records from V11.16 are not equivalent to authoritative HyperROOT forest publication.
- 10s/15s production watermarks are still the concurrent design. The long capture-clock watermark is only an offline reproducibility aid; paced receive-clock testing demonstrated overlapping workers with 0ms watermark for the fixture.

## Reproduction

```sh
make all ubsan integration_build test_frame_pool test_root test_ipc test_claim test_mailbox test_proof
python3 tools/integration_v11_18.py --root /mnt/data \
   --out reports/v11_18_integration_gate.json
```

The full release archive excludes the PCAP binary inputs and any private permit signing keys.
