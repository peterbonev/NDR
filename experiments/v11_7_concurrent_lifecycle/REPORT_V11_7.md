# HF-X NDR V11.7 — Local evaluation report

## Implementation verification

- C11 native compile: PASS (`-std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread`).
- Test suite: **21/21 PASS** in normal build and **21/21 PASS** with UBSan build substituted in place of the executable.
- Real offline corpus: **15/15 PCAPs**, **615,437 packet records**, full record and both-analysis-track counts reconcile; **0 pool drops** in diagnostic 0/5ms watermark runs.
- Post-alarm header-only records: **94,011**, full-read records **521,426**. Captured bytes *not read from offline source files* after alarms: **33,457,234**. This is I/O accounting, not an observed CPU-speed improvement.
- **15 experimental alarm episode openings** and **1 idle-gap closures** with the chosen 1,000 packets/s, source-PCAP-time test heuristic; **not** verified attack onset/end, recall or precision.
- In this run there were **0 monitor-scope overflows** and **0 monitor key-registration races**. Explicit capacity-overflow synthetic test also passed (32,768 scopes + extra unique services).
- Controlled real-capture subset with *default* 10s/15s watermark settings: three PCAPs (CAIDA, SYN flood, mixed UDP amplification), all packet counts reconciled, zero pool drops, zero observed ordering regressions. For two longer traces, capture/sort/analyze workers overlapped; the short burst completed before either watermark could finalize it.
- A paced synthetic test establishes that an immediate rate alarm can open **before the capture worker finishes**.
- Pointer safety: comparator claims slots before sorting. Fixed 1,024-item batch avoids strand/overclaim bug. Atomic shard-occupancy directory avoids repeated full per-slot scans but still performs O(slots/64) bitmap scanning.

## Independent scientific limitations

1. **No independently reviewed time-aligned attack labels**. These metrics do not establish true/false positives, detection recall or Stage 1 SSM readiness.
2. The experimental rate trigger itself is deliberately uncalibrated. Some filenames suggest attacks, but filenames are **not ground truth**.
3. Current V11.7 payload behavior: normal offline PCAP reads the full record, but its NDR analysis is still header-level. After an alarm it skips trailing bytes. The Linux receive path uses bounded header prefixes regardless of alarm state, so live full-inspection-to-header-only optimization is not yet demonstrated.
4. Capture-specific original PCAP timestamps (offline replay) are not local machine receive timestamps (live). Live NIC hardware timestamp, jitter and packet loss are not measured.
5. The monitor table has **no idle-scope recycling**; eventual saturation is expected in a true 24/7 service, and a separate high-fanout strategy is required. Overflow is reported, not silently accepted as a positive detector result.
6. No globally sorted packet stream, total TCP reassembly, persistent HyperROOT publication, 600s full-frame retention arena, or trainable schema-9 sequences yet. Per-shard ordering and candidate detection only.
7. Episode closure based on inactivity is an **observed end of traffic**, not independently verified restoration of service. `OPEN_AT_EOF` is not a definitive attack end.
8. The lock-free/CAS claim is for data-plane worker handoff and bounded monitor updates; no formal lock-freedom proof or multi-Gbps local NIC benchmark has been performed.
9. No GitHub Actions were used or created. Third-party PCAP payloads are not published.

## Next: V11.8

Implement a true time-indexed slab directory with age-bounded safe reuse; per-service high-fanout fallback and 600-second history; integrate a qualified deterministic G01/G02/G04 verdict gate; then test real `AF_PACKET` capture, drop accounting, 10s-vs-15s latency, CPU throughput and benign-window FPR on a permitted local machine. Schema-9 training remains HOLD pending independently labeled residual misses.
