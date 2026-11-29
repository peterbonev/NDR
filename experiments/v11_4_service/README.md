# HF-X NDR V11.4 — Bounded service-evidence ring (C11)

**Status:** reproducible read-only research implementation. Not production-qualified and not a calibrated intrusion detector.

This scanner advances V11.3's *capture-global* statistics to **per-destination host**, **per-service**, and **potential reflection-channel** histories. A per-scope 617-second fixed ring maintains two independent event-time watermark tracks (10s and 15s) with 1s, 5s, 10s, 60s and 600s causal summary windows. It uses no sockets, external executables for parsing, mmap, databases, background scheduler, model weights, or network replay. It reads classic PCAP bytes through `FILE*` / stdin. Python is used exclusively for local tests, reports and a gzip reader in the offline CLI runner, not for core detection.

## Build and smoke test

```sh
make test
./build/ndr_stage1_service /path/to/capture.pcap --id capture1 --max-scopes 2048 --top 12
./build/ndr_stage1_service /path/to/capture.pcap --protect 10.0.0.2 --id capture1
python3 tools/run_all.py --root /directory/containing/15/original/pcaps --out reports
```

The `--protect` option accepts a monitored IPv4/IPv6 address and can be repeated up to 16 times. Without it, the observer uses **unverified packet-direction heuristics**; output MUST NOT be construed as accurate protected-service accounting in all network topologies. The report deliberately omits endpoint addresses and emits only per-capture ephemeral scope IDs.

The 10s and 15s watermarks are based on **original PCAP timestamps in file-ingestion order**. File timestamps are not operating-system packet-arrival timestamps, and EOF flushing is a research-only convenience. Real NIC latency and reordering are unmeasured.

## Scope semantics

* `host`: all inbound IP packets to a destination, including fragments with missing ports. In default observed mode this is a destination-only view, not a protected-host declaration.
* `service`: destination host + transport + destination port, or the responder's source port for traffic classified as reverse direction. True service direction should be specified with `--protect`.
* `reflection_channel`: potential victim destination host + UDP/TCP source-service port. A source-port hint **does not prove** an attack, request spoofing, packet amplification or server resource exhaustion.

These are **overlapping views**. Never sum their packet counters as though they represented distinct packets. Both SYN burst rates and the count of distinct destination ports must be interpreted with the corresponding host scope and observation quality.

## Bounds and correctness

- Fixed maximum of 2,048 concurrent scope entries; default `--max-scopes 512`. Each active scope has 617 buckets × two watermark-specific counter sets. Capacity is fixed for the duration of a run; no unbounded per-flow allocation.
- When full, only a scope whose latest packet is at least 617 seconds older than the current maximum event timestamp may be recycled. Expired scope generations are recorded, and their lifetime aggregate counters are preserved in `retired_accepted_*`. Their *individual historical peaks* are not preserved in the per-scope report.
- If the active scope limit is exceeded, `scope_quality.overflow_*` records **unattributed scope-event attempts**. The report is incomplete for that class; raising the limit may still be insufficient during many-port bursts.
- When records arrive more than 10s or 15s behind the observed maximal PCAP event timestamp, each track has its own admission decision. Provisional ring slots and finalized rolling sums are distinct.
- A 600s window is 600 complete seconds, not 600 packet records. An offline EOF flush closes remaining incomplete windows and is explicitly marked `eof_flush=true`.
- Fragmentation that hides transport ports still contributes to host-level traffic statistics; L4 service attribution remains unresolved.
- No packet-level TCP reassembly, NIC drop counters, host resource telemetry, exact amplification factor, verified incident ground truth, packet-frame retention, or SSM inference is implemented in this stage.

## Scope and baseline gates

Offline tests cover 10s/15s boundaries including microsecond offsets, 600s expiry, million-second gaps, service-specific SYN bursts, TCP bidirectional accounting, reflection hints, unparseable input, fragmentation, byte-versus-packet peaks, scope capacity, hash-table recycling and output-label gates. The 15 uploaded PCAPs and stitched CAIDA samples are cross-checked against the frozen V11.3 capture/parse/length counters.

Training-admission status for **all** real samples remains `HOLD`; G01/G02/G04 are **evidence** groups, not attack verdicts. No false-positive rate or recall is calculated without independent time-aligned labels.

See `REPORT_V11_4.md` for measured results. Full raw PCAPs are not included in the repository or release package.
