# HF-X NDR V11.20 — Offline qualification report

**Date:** 2026-11-30. **Verdict:** native PCAPNG and optional HyperROOT NDR evidence-root backend PASS controlled offline integration. Full general HyperROOT engine absorption and physical NIC qualification remain HOLD.

| Gate | Result |
|---|---|
| Complete Python test suite | 155 / 155 PASS |
| Native and UBSan NDR component builds/tests | PASS |
| C11 HyperROOT importer, UBSan, linkable API | PASS |
| HyperROOT module built with upstream-style Makefile in isolated reproduction tree | 5 / 5 tests PASS |
| ASan+UBSan memory-backed WebDDoS | PASS, 186 requests, 186 responses |
| ASan+UBSan HyperROOT importer | PASS, 5 signed synthetic records |
| Original 15-PCAP corpus | 615,437 / 615,437 packets in each track |
| TCP payload sessions | 819 |
| HTTP requests / responses / pairs | 286 / 271 / 269 |
| Metadata packet drops | 0 in the diagnostic settings |
| Native PCAPNG with real-capture payloads | 3 repackaged captures, 36,097 packets, exact L7/accounting parity |
| Independently sourced PCAPNG captures | NOT QUALIFIED |
| Real proven attack windows | 0 |

## Changes from V11.19

- Native, strict PCAPNG SHB/IDB/EPB ingestion without an intermediate classic-PCAP file; original EPB payload offsets preserved for session L7 reads.
- Rejects malformed PCAPNG streams with explicit `INCOMPLETE` and process nonzero exit.
- New optional synchronous HyperROOT NDR evidence-root backend; signed, journal-linked source validation, immutable root records, ordinal-based O(1) reads and idempotent crash-conscious import.
- New tests and public C API, plus separate reproducible upstream-style module build target.

## Measurements and limitations

The source-byte skip accounting differs between classic PCAP and native PCAPNG: native PCAPNG currently reads and validates whole blocks, even when only headers are analyzed after an alarm. Do not interpret L7 suppression as reduced disk I/O. The measured `--l7-memory` ASan case is a test of frame lease validity, not live NIC capture.

The HyperROOT root-node records carry authenticated historical evidence and are append-only. They are **not yet** part of the existing general-purpose HyperROOT `HRArena`/model-inference forest queries. The NDR cold control worker emits a signed export; synchronous import must be invoked explicitly. Root-level multi-file publication is recoverable by idempotent retry for clean prefixes, not a fully atomic multi-root transaction. Reader and importer tests use synthetic Ed25519 identities and do not qualify real attack labels.

Next development gates: wire cold import to a source-close/published-proof event (never the packet hot path); implement upstream integration tests with the full HyperROOT repository; qualify independent native PCAPNG samples including options and failure recovery; broaden encrypted/binary L7 metadata safely; finally perform local NIC tests after integration completion.
