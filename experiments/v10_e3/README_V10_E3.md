# HF-X NDR V10-E3 — Offline adversarial packet evidence

**2026-11-20 — One external real attack-example PCAP processed; 24/24 offline tests PASS; HF-X NDR detection metrics NOT measured.**

Read `REAL_CAPTURE_RESULT_V10_E3.md` for verified byte-level findings. The original PCAP is **not bundled**; it remains with its publisher. `evidence_real_sample/` contains normalized output from that real capture without its source packet payloads or the raw remote IP.

## Changes from E2

1. **Corrected flow-label service key** in `scripts/evaluate.py`: a Zeek-labeled flow's responder port is the scorer-only service identity, rather than treating the attacker's ephemeral source port as an inbound service.
2. **Strict unmatched flow propagation:** unresolved packets invalidate same-bin service classifications conservatively. Host windows remain unknown too. Unresolved/background samples do not become benign TN.
3. **Bounded session-driven graph facets:** `scripts/graph_evidence_v10_e3.py` reconstructs local vs external service roles from TCP SYN (or UDP first-observed with explicit low-confidence provenance), preserving only cardinalities rather than external IP identifiers. Temporal resolutions: 1s, 5s, 60s. Candidate selectors are *research filters*, never HF-X alerts or ground truth.
4. **TCP contradictory overlap**: `scripts/tcp_overlap_evidence_v10_e3.py` compares actual byte values in overlapping TCP sequence spans within the **same directional stream**, not only packet SHA256. Does not preserve raw payload in output. Requires local classic-PCAP input.
5. **Read-only parsing enhancement** in `scripts/pcap_facts.py`: TCP seq/ack and payload byte count/hash, respecting IPv4/IPv6 payload lengths. Explicit truncation and unsupported cases fail closed.
6. **Bounded corpus acquisition and PCAP-only ZIP extraction** in `scripts/acquire_verified_v10_e3.py`: strict HTTPS allowed endpoints, byte quotas, SHA256, manifestable results, PCAP-only extraction, no executing archive contents. Requires approved workstation network access. Passwords supplied through an environment variable, not command args. ZIP AES-encrypted files may require separate safe offline handling.
7. **Unit/regression tests:** 24 cases total, all PASS on this environment; **real raw-PCAP evidence and synthetic fixtures clearly separated**.

## Reproduction

```bash
cd hfx_ndr_v10_e1
python3 -m unittest discover -s tests -v

# The only externally acquired real capture that has been validated so far:
python3 scripts/pcap_facts.py --pcap /secure-corpus/id1.cn-inject.pcap \
  --output evidence/facts.jsonl --stats evidence/decode.json
python3 scripts/graph_evidence_v10_e3.py --packets evidence/facts.jsonl \
  --host 172.20.6.1 --output evidence/graph.json
python3 scripts/tcp_overlap_evidence_v10_e3.py --pcap /secure-corpus/id1.cn-inject.pcap \
  --host 172.20.6.1 --output evidence/tcp_overlap.json

# Optional external acquisition on a properly authorized local host only:
python3 scripts/acquire_verified_v10_e3.py fetch \
  --url 'https://www.malware-traffic-analysis.net/2026/02/28/2026-02-28-traffic-analysis-exercise.pcap.zip' \
  --output /secure-corpus/mta-case.pcap.zip
# If the ZIP is ZipCrypto encrypted, set a password in an environment variable
# per the publisher's instructions; do not extract embedded files other than PCAP.
python3 scripts/acquire_verified_v10_e3.py extract --zip /secure-corpus/mta-case.pcap.zip \
  --out /secure-corpus/extracted --password-env MTA_ARCHIVE_PASSWORD
```

## Non-qualification warnings

- We do **not** have HF-X baseline executable/commit/config and its recorded per-packet or per-window alerts; no claims of HF-X recall, FPR, or improvements.
- A single injection example is not proof of detection generalization or zero-day capability.
- This Python reference code is bounded, replay-free and CPU-first, but is **not** the production C11/SIMD packet engine. In particular, TCP sequence modulo wrapping, incomplete TCP handshakes, midstream captures, session reuse, IPv4/IPv6 fragmentation, PCAPNG and capture loss still need larger-corpus validation and qualified production implementation.
- Service triage does not infer actual application-layer protocol solely from a port; `service_port` is a port/role descriptor. UDP first-observed role is explicitly uncertain.
- CTU-13 dataset guidance corrected per its publisher: complete privacy-sensitive mixed-traffic PCAP is not publicly distributed. Downloadable botnet-only PCAP and expert-labeled bidirectional flow logs are useful, but a full mixed-traffic packet-level FPR requires suitable independent benign captures.
- Malware case answers and attacker identities must remain hidden from the baseline engine; scorer-only metadata is not a model feature.
- HyperROOT persistence remains future work, as does schema-9 SSM training.
