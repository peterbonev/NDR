# HF-X NDR V11.11 qualification report

## Verified offline evaluation

The **15 user-uploaded PCAPs** were parsed and reconciled, totaling **615,437 packets**. Both analysis tracks accounted for every packet with zero diagnostic pool drops. The deterministic experimental gate produced the same **11 candidate-alarm episodes** as V11.10, and **89,114 packets** used the existing header-only transition.

The new target-first index issued **88,456** candidate checks, opened **11** indexed candidate episodes, and preserved target attribution with **0 target overflows**. It recorded **89,125 post-alarm source observations**. The fixed, eight-way source table reported **19,724 exact source-attribution misses** across all captures, including **19,610** in the spoofed SYN-flood capture. These are source-table limits, **not packet drops**. There are **zero confirmed malicious sources** and **zero independently qualified pattern roots**.

### Tests

- 56 Python regression tests passed.
- Native C11 attack-index unit passed, including target-vs-source identity, reflection grouping, expiry, saturated source sets, concurrent source updates, and candidate/proven separation.
- UBSan native unit passed; existing timewheel/history units passed in normal and sanitizer modes.
- All source/monitor/Makefile bytes match the locally tested Git blob hashes.

### Unresolved gates

Independent service-window labels; legitimate high-throughput controls; formal lock-free progress proof; target-slot generation/recycling for indefinite 24/7 service; physical NIC bidirectionality and kernel-loss accounting; HyperROOT durable evidence publication; SSM training only after independent deterministic misses.
