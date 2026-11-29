# HF-X NDR V11.5 — High-speed attack alarm lifecycle (C11 reference)

**Status: offline experimental, no production attack verdicts.**

Implements the post-alarm processing mode requested for high-speed, bounded-duration Stage 1 vectors:

```
NO_ALARM  --(qualified G01/G02/G04 detection)-->  ALARM_ACTIVE
                                                        |
                                     only a bounded header prefix is inspected;
                                     rest of captured frame is skipped
                                                        |
                             time-bounded per-scope counters and 600s history
                                                        |
                               QUIET_HOLDDOWN / OPEN_AT_EOF / RETIRED
                                                        |
                                            full packet reading resumes
```

The native parser remains read-only. It **does not** open network sockets, replay captured traffic, use kernel network stack operations, memory-map capture data, spawn a scheduler, or train an SSM. The only persisted outputs are offline evidence and summaries.

## Exact behavior

- V11.4 per-host, service, and reflection-channel counters remain intact, with 1s/5s/10s/60s/600s windows and 10s/15s reordering tracks.
- The event lifecycle is keyed by `ScopeKey` (protected host + protocol + port, or reflection source port; non-TCP/UDP G01 uses host+IP-protocol). **Do not** switch an entire interface to header-only because one destination is attacked.
- On a test alarm, the current frame has been fully read. Subsequent **matching** frames are inspected through at most 512 bytes of capture prefix to identify IP/L4 headers, TCP flags and fragmentation. Where supported, `fseeko` skips the remainder of a seekable PCAP; pipes are consumed with a fixed discard buffer. The prefix can contain incidental payload bytes but no L7/payload content is interpreted, retained, or scanned in this mode.
- Unknown/malformed packet headers, unsupported encapsulation, or packets not attributable to the active incident **fail open to full reading**. This conservatively preserves diagnostic coverage.
- Normal stream statistics continue using the original PCAP wire length, packet/byte counts, SYN/SYN-ACK/RST and response-port hints. Captured-byte truncation accounting remains separate.
- Once a service falls below the experimental activity floor for a configurable 5-second hold-down, a **QUIET_HOLDDOWN** end marker is emitted and full reading resumes for that scope. A PCAP ending while an alert is still active becomes **OPEN_AT_EOF**, not a fabricated definitive attack end.
- Episode event IDs and summary counters are bounded: 4,096 event records per run. Overflow is explicit. Service scope overflows still exist and are NOT silently treated as a successful inspection.
- The test alarm source `--test-alarm-pps` is intentionally **disabled by default**; there is no qualified production alarm detector yet. The future detector must invoke the same `open_episode` interface for validated G01/G02/G04 evidence.
- Source and destination IP addresses stay internal to scope indexing; no packet/IP lists are published in output. The emitted `scope_id` is **not** a stable global identity across runs.

## Build and tests

```sh
make test
make ubsan
```

## Offline example

```sh
./build/ndr_stage1_lifecycle /path/to/amp.UDP.DNSANY.pcap \
   --test-alarm-pps 1000 --test-vector g04 --recover-s 5 \
   --max-scopes 2048 --top 0 --id dns_amp_example > evidence.json

python3 run_validation.py --root /path/to/pcap-directory \
   --bin build/ndr_stage1_lifecycle --out reports
```

**These switches produce uncalibrated test alarms only.** An alarm is not proof of service exhaustion or maliciousness. The reference classifier uses file order and PCAP timestamps, which are not real packet ingestion times and cannot qualify the 10s vs 15s production reorder policy.

## Known limitations and next gates

1. No confirmed malicious/benign time-aligned labels; do not calculate recall/FPR or train schema-9.
2. No live AF_PACKET capture interface or NIC drop accounting; header-only capture path may behave differently for real NIC drivers.
3. For TCP packets shorter than the prefix, there are no additional payload bytes to skip. Even a header-only classification has per-packet overhead.
4. No payload recovery after the alarm. Retain the pre-alarm evidence history before switching if future incident reconstruction requires payload.
5. The 512-byte prefix can include trailing L7 bytes, but no L7 parsing is performed. Full *byte-precise* header-only acquisition would require a multi-stage variable-length header reader (including VLAN, IPv6 extensions, and TCP options).
6. Scope saturation can still prevent per-service alarms; hierarchical high-fanout aggregation is next.
7. Episode endpoint is inferred from packet activity, not independently confirmed restoration of the service.
8. The implementation is a self-contained V11.4-derived reference, not yet integrated with the frozen production NDR detector or HyperROOT persistent publication.
