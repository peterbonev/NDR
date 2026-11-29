# HF-X NDR — Passive Network Detection and Evidence Memory

CPU-first, C11-oriented network detection research. The current material includes V10 adversarial-PCAP evaluation, V11 Stage 1 attack-vector ontology, schema-9 SSM corpus planning, and V11.2 real-PCAP qualification reports.

## Verified status (2026-11-29)

- Stage 1 focuses on bounded DoS/abuse vectors (G01 flooding, G02 TCP state, G04 reflection/amplification).
- The offline analysis of 15 provided captures produced 615,437 parsed packet records. This is a **corpus inspection**, not a qualified HF-X detector benchmark.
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
