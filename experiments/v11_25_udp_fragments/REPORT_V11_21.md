# HF-X NDR V11.21 — Mixed-interface PCAPNG and read-only evidence forest

Date: 2026-11-30. **Verdict: controlled offline integration PASS. Entire production architecture remains HOLD.**

## Changes

- PCAPNG: native Enhanced Packet Blocks can now carry different *supported* link types in one section/file (Ethernet DLT 1, raw IPv4/IPv6 DLT 101, Linux SLL 113, SLL2 276). Each packet retains the interface ID, file capture index, its own DLT and original immutable byte offset. A new SHB resets the interface table; the endianness may change between sections. Unsupported or out-of-section interfaces, source timestamps without representable 32-bit seconds, corrupt blocks and untimestamped SPB still return INCOMPLETE.
- Packet identity: interface ID is now an explicit origin discriminator, alongside the local receive timestamp, capture source, unique ingestion sequence and 5-tuple. The original PCAP time is retained only for source evidence/offline sorting.
- No queue or payload copy was added to the hot sorting stages. Header-only monitoring remains attack-scoped; the PCAPNG reader still validates/reads the full block, so do not claim physically skipped PCAPNG bytes.
- HyperROOT evidence backend: added cold-path verified catalog (G01/G02/G04 node counts) and read-only NodeID-based lookup `node_id = ((uint64_t)root_id << 32) | ordinal`. Full catalog verifies records one by one (O(n)); individual node lookup uses O(1) fixed offset. The query facade takes a shared nonblocking directory lock and returns HOLD if the writer holds the directory. All proof records are historical; they are never restored as live permissions.

## Tested observations

| Gate | Result |
|---|---|
| Complete NDR Python suite | **159/159 PASS** |
| HyperROOT cold importer + forest tests | **9/9 PASS** |
| New mixed-DLT native PCAPNG HTTP request/response | **PASS**, including big-endian section |
| Mixed-DLT memory-backed L7 under UBSan and ASan | **PASS** |
| PCAPNG interface table reset between sections | **PASS** (invalid packet rejected) |
| Three real-data payloads repackaged into PCAPNG | **36,097 packets**, parity PASS |
| Original 15-PCAP corpus | **615,437 packets**, both sort tracks PASS |
| TCP sessions | **819** |
| HTTP requests / responses / pairs | **286 / 271 / 269** |
| Packet pool drops under diagnostic configuration | **0** |
| Verified malicious real incidents | **0** (remain unqualified) |

## Known limitations and next work

- The original 15 captures are classic-PCAP inputs (one has a `.pcapng` suffix but PCAP magic); the PCAPNG captures in V11.21 are constructed from real PCAP payloads or synthetic protocol fixtures. No independent PCAPNG-source corpus qualification.
- Native PCAPNG supports timestamped EPBs, with the supported DLTs listed above; it does not support untimestamped SPB, every optional PCAPNG metadata block, or automatic normalization of unsupported links.
- The HyperROOT forest query facade is **read-only, separate-root storage**, not general HRArena/model forest integration or a transactionally atomic multi-root write. The full catalog is intentionally O(n), not O(1). The cold path uses a shared file lock; the packet hot path remains lock-free.
- No live `AF_PACKET` measurements, real attacker label recall/FPR, encrypted TLS/QUIC decryption, arbitrary L7 protocol coverage, or production automated mitigation was qualified. Physical NIC tests remain deferred until offline development/integration gates close.
- Capture, sorting and analysis remain simultaneous preallocated C11 atomic worker pools, with bounded and explicitly reported saturation behavior. No GitHub Actions, DB, mmap, or kernel network replay.
