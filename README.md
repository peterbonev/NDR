# HF-X NDR — Passive Network Detection and Evidence Memory

## Current canonical development checkpoint — V11.25 (2026-12-01)

Use [`experiments/v11_25_udp_fragments/`](experiments/v11_25_udp_fragments/) for the latest cumulative source tree. Historical directories are preserved, not competing branches. V11.25 includes V11.23 TLS and V11.24 bounded flow-pool changes plus source-integrated UDP fragment structural reconstruction. `make test_udp_fragment` passes targeted native and sanitizer tests; full engine, synthetic PCAP tests and real corpus requalification remain HOLD. No checksum verification, independently proven attack windows or physical NIC qualification. See the [stage report](experiments/v11_25_udp_fragments/REPORT_V11_25.md). Older status and publication index entries are historical.

CPU-first, C11-oriented network detection research. The current material includes V10 adversarial-PCAP evaluation, V11 Stage 1 attack-vector ontology, schema-9 SSM corpus planning, and V11.2 real-PCAP qualification reports.

## Verified status (2026-11-29)

- Stage 1 focuses on bounded DoS/abuse vectors (G01 flooding, G02 TCP state, G04 reflection/amplification).
- The offline analysis of 15 provided captures produced 615,437 PCAP records (615,430 decoded IP packets). This is a **corpus inspection**, not a qualified HF-X detector benchmark.
- No production HF-X recall/FPR or schema-9 SSM model has been qualified; packet-aligned independent labels are still required.
- AF_PACKET live-NIC capture remains deferred to local development.
- HyperROOT persistent publication is not yet implemented.

## Architecture constraints

Deterministic CPU-first pipeline; no kernel-network replay of untrusted captures; no automatic execution of malware; maintain separation between captured facts, hypotheses and independently verified labels. No GitHub Actions.

## Content map

- `research/`: design and evaluation protocols.
- `reports/`: V11.2 observed statistics and qualification status.
- `data/manifests/`: provenance and corpus-admission data.
- `tools/`: reproducible offline analysis tools (where published).
- `data/raw/`: deliberately excluded third-party PCAP binaries; obtain from original publishers and verify before use.

The source PCAP files are not included in this public repository because redistribution permissions and personally identifying network data may differ by dataset. Preserve their hashes and source URLs instead.

## V11.3 native C11 qualification

- `experiments/v11_3_native/` contains the bounded C11 offline evidence scanner, local tests, and G01/G02/G04 candidate observations from 15 uploaded captures.
- 13/13 local and 13/13 UBSan tests pass; native versus V11.2 packet, L3, SYN and wire-byte cross-checks match on all 15 files.
- Candidate flags are **not calibrated attack verdicts**; SSM training remains on HOLD. The 600s live circular retention engine remains unimplemented.

## V11.4 service-scoped rolling evidence ring

- `experiments/v11_4_service/`: C11 per-host, per-service and potential reflection-channel statistics with fixed 617-second rings, parallel 10s/15s event-time watermark tracks, 1s/5s/10s/60s/600s aggregation, and idle-scope recycling.
- Tested read-only on 15 original PCAPs (615,437 packet records), plus a stitched 409,073-record CAIDA trace. All 15 parser and capture-quality checks match V11.3; 18/18 C11 local tests also pass with UBSan.
- **Not production-qualified:** some high-fanout captures exceed the 2,048-scope pilot capacity, no independent packet-aligned labels have been admitted, no measured live NIC arrival delays, no attack verdict calibration, and no schema-9 SSM training.
- `experiments/v11_4_service/hfx_ndr_v11_4_scoped_ring_qualification.zip` contains the complete reproducible source and derived reports, including the large per-capture JSON exports; it excludes raw third-party PCAP bytes.
