# HF-X NDR V11.19 — Concurrent frame retirement, pressure and offline PCAPNG intake

Status: offline validated reference. This specification **does not** authorize live NIC capture,
automated mitigation, inferred proof admission or a claim that the HyperROOT forest has absorbed the evidence.

## 1. State and publication order

- Capture metadata slot: `FREE -> WRITING -> LIVE -> RETIRING -> FREE`.
- Both time-order analysis tracks use one `completed_tracks` atomic counter. Each track records `track_claim[track]=2` then performs `atomic_fetch_add(acq_rel)`. Exactly the second completion (previous value `1`) claims `CAP_RETIRING` and releases one metadata slot and one capture frame lease. A standalone counter prevents the **store-buffering race** of two separate stores and cross-loads, where both tracks previously saw the other as unfinished.
- Slot reuse resets the counter to zero **before** publication. Shutdown reports `retirement.incomplete_slots_at_eof` and `retirement.errors`, returning nonzero if either is nonzero.
- A memory-backed frame slot has **one atomic generation+lease word**: upper 35 bits generation and lower 28 bits reference count. A stale token from an earlier generation cannot increment or decrement the current block's lease. Never wrap generation: exhausted blocks transition to `RETIRED`.
- Frame availability is tracked by 64 C11 atomic bitmap words (up to 4096 blocks) and an atomic free-count. A full pool returns immediately without scanning blocks. Available claims scan at most 64 words and acquire one zero-contention-free bit by CAS. No FIFO queue or blocking handoff is introduced.
- `saturation_events`, `recovery_events`, `fast_full_rejects`, `claim_word_visits`, `retired_blocks`, `free_slots` and `admission_misses` are observable. The metadata pipeline must continue when payload admission fails; L7 evidence is marked `PARTIAL_HOLD`.
- JSON `remaining_live` is a pre-parser-teardown snapshot. Successful exit is the authoritative assertion that final parser references are released. `retirement.incomplete_slots_at_eof` is measured after all workers join.

## 2. C11 classic-PCAPNG offline converter

`build/ndr_pcapng_convert source.pcapng new-output.pcap`

- Supports Section Header Blocks, Interface Description Blocks, timestamped Enhanced Packet Blocks; multiple sections/interfaces only with one consistent supported link type (Ethernet `1`, raw IP `101`, Linux cooked `113`, Linux cooked v2 `276`).
- Reads per-interface decimal timestamp resolution 10^0..10^9, binary 2^0..2^29, and signed second offset; output is little-endian nanosecond classic PCAP.
- Rejects timestamp-less Simple Packet Blocks, malformed lengths/trailers/options, unsupported link types, incompatible interface geometry, and timestamps outside classic-PCAP range.
- Converter creates a new file exclusively; on conversion failure it removes the partial output. Never overwrite an original capture. The parser does **not** use OS network replay or packet sockets.
- The converter is a **standalone offline preprocessing tool**, not a direct PCAPNG ingestion mode in the concurrent engine. Parity on synthetic PCAPNG wrapping of real PCAP bytes is not independent native-PCAPNG corpus qualification.

## 3. Qualification and limits

- `tests/frame_pool_pressure_unit.c`: 10,000 full-pool rejection checks without additional word scans; 12,000 concurrent frame transfers; stale-lease rejection; generation retirement.
- `tests/slot_completion_unit.c`: 5,000 simultaneous completion races in native and UBSan.
- `tests/test_frame_pressure_v1119.py`: paced capture/sort/analyze reuse, explicit L7 gap on saturation.
- `tests/test_pcapng_v1119.py`: endian, nanosecond, microsecond, binary resolution, offsets, malformed captures and link type deny tests.
- `tools/test_pcapng_real_parity.py`: supplied classic PCAP inputs repacked to PCAPNG, converted and checked for L7 parity; outputs only aggregate counters.
- `tools/repeat_pool_recovery_v11_19.py`: repeated 4,096-frame saturation test, no metadata loss or incomplete slots.

This qualification **does not** measure sustained physical-NIC packet rate, loss/jitter, TLS/QUIC decryption, arbitrary PCAPNG vendor blocks, maliciousness recall/FPR, or authoritative HyperROOT publication. No scheduler, database, `mmap`, GitHub Actions or kernel-network replay is added.
