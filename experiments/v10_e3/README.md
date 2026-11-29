# HF-X NDR V10-E1 — IoT-23v2 real-evidence qualification harness

**Status 2026-11-20: harness created, local synthetic-fixture tests PASS; independent PCAP evaluation NOT RUN.**

The data host did not serve dataset files to the execution environment used to build this package. HF-X NDR executable/baseline export was not accessible either. **There are no real-PCAP precision/recall/FPR values here.** This is a local-offline experiment package for obtaining those values once the four selected captures and frozen HF-X baseline are available.

## Files

- `scripts/fetch_iot23v2.py`: download 2 benign devices + 2 distinct malware scenarios directly from the IoT-23v2 directories; SHA256 of every delivered file; no executable malware.
- `scripts/pcap_facts.py`: read-only classic-PCAP extractor to packet metadata JSONL; Python reference only, not production C11 replacement. Handles Ethernet, VLAN, Linux SLL/SLL2, RAW IPv4/IPv6, TCP/UDP; rejects PCAPNG and logs unsupported/unparsed classes.
- `scripts/evaluate.py`: strict packet-to-Zeek-label reconciliation; fixed event-time service and host windows at 1, 5, 60 seconds, FP/FN/TP/TN/recall/precision/FPR and candidate missed/FP patterns.
- `scripts/aggregate.py`: micro + capture-macro rollups; separate benign capture false-alert exposure; scenario-identity gates.
- `tests/test_evaluator.py`: synthetic **unit** fixtures with PASS/FAIL output.
- `DESIGN.md`: frozen experimental protocol and explicit SSM advancement gate.

## Local-only execution

Use Python >=3.10. No third-party pip packages, database, mmap, raw packet socket, Docker, kernel network replay, sandbox network stack, or GitHub Actions required.

```bash
python3 -m unittest discover -s tests -v
python3 scripts/fetch_iot23v2.py --out data/iot23v2
```

For each scenario, use the paths in `data/iot23v2/download_manifest.json` (exact source filenames vary across scenarios):

```bash
python3 scripts/pcap_facts.py \
  --pcap data/iot23v2/<SCENARIO>/pcap/<EXACT_NAME>.pcap \
  --output evidence/<SCENARIO>/packets.jsonl \
  --stats evidence/<SCENARIO>/decode_stats.json
```

**Separately run the actual frozen HF-X deterministic baseline** in its offline read-only PCAP mode on that *same* PCAP, exporting `evidence/<SCENARIO>/baseline_alerts.jsonl` using the stable contract below. Do **not** use the expert label log, `labels.config`, scenario malware name, or future packets as baseline input. If this path is not yet implemented in the application, the baseline comparison is blocked; never fabricate an empty alert file.

```bash
python3 scripts/evaluate.py \
  --packets evidence/<SCENARIO>/packets.jsonl \
  --labels data/iot23v2/<SCENARIO>/labeled_flows/<EXACT_LABELED_NAME> \
  --alerts evidence/<SCENARIO>/baseline_alerts.jsonl \
  --host <CAPTURE_HOST_IP> --scenario-type benign \
  --capture-id <SCENARIO> --device '<DEVICE_TYPE>' \
  --pcap-stats evidence/<SCENARIO>/decode_stats.json \
  --output evidence/<SCENARIO>/assessment.json
```

For a malware capture, set `--scenario-type malware --family Hakai` (or the corresponding family) rather than `--device`. Aggregate only when each scenario is evaluated:

```bash
python3 scripts/aggregate.py evidence/*/assessment.json --output evidence/aggregate.json
```

`QUALIFICATION` refers to label coverage / review readiness, **not** a detection-performance PASS. Data and source hashes must be preserved. Reports may not be compared across model revisions unless capture manifest, ground truth, windows and label-join policy are identical.

## HF-X baseline alert JSONL contract (one decision per line)

Service-specific alert:

```json
{"ts": 1533052801.75, "scope": "service", "host_ip": "192.168.100.113", "proto": "tcp", "service_port": 23, "reason": "service-abuse-rule-v10"}
```

Host-wide alert (used for cross-port scans; scored only in host-level view):

```json
{"ts": 1533052801.75, "scope": "host", "host_ip": "192.168.100.113", "reason": "fanout-rule-v10"}
```

These are **schema examples**, not observed events or claims that the frozen baseline produces these alerts. `ts` is the causal event timestamp on the PCAP clock (epoch seconds); no lookahead or post-hoc relabeling. For session-window detectors, emit at the earliest moment evidence was sufficient, not at window start before inputs existed. Use one baseline revision and configuration for every capture; record the engine version/commit and SHA256 of exported alerts separately.

## Restrictions

- No physical NIC captures in this phase.
- No live traffic, no sandbox OS network stack, no application payload execution; PCAP is read-only inert evidence.
- No adaptive model training on the held-out evaluation files.
- Do not count `Background`, unknown, conflicting flow matches, missing labels, unmatched alerts, or unscorable windows as verified benign samples.
- No schema-9 SSM promotion based on synthetic unit test results.
- For full 28-capture / high-volume logs, replace this Python pilot's bounded in-memory flow index with a streaming/sharded read-only C11-compatible evidence join; do not raise `--max-flows` blindly.

Source: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/ (original curated IoT-23v2 dataset; 20 malware captures and 8 benign captures).

## V10-E2 update — prioritized adversarial datasets

**Read `CORPUS_V10_E2.md` first.** Dataset policy has changed: DEF CON CTF and recent malware infection PCAPs now lead the blind behavioral experiment; CTU-13 and corrected CIC-IDS provide metric-quality labels after alignment. The original IoT-23v2 downloader remains available only as a supplementary cohort.

`sources_v10_e2.json` is a **source catalog**, not a downloaded corpus. A failed download is never considered a tested capture.

```bash
# Work on locally acquired PCAP files only, with the capture held outside Git.
python3 scripts/pcap_facts.py --pcap /secure-data/sample.pcap \
  --output /secure-data/sample.facts.jsonl \
  --stats /secure-data/sample.decode.json

# Run an unlabeled behavior profile (no TP, FP, FN or TN), before looking at case answers.
python3 scripts/triage_unlabeled.py \
  --packets /secure-data/sample.facts.jsonl --host 10.0.0.8 \
  --output /secure-data/sample.triage.json

# After running actual frozen HF-X baseline, optionally provide its alerts:
python3 scripts/triage_unlabeled.py \
  --packets /secure-data/sample.facts.jsonl --host 10.0.0.8 \
  --alerts /secure-data/sample.hfx_alerts.jsonl \
  --output /secure-data/sample.alert_triage.json

python3 -m unittest discover -s tests -v
```

Substitute the actual protected host confirmed independently from the packet capture; `10.0.0.8` is a placeholder, not a documented case host. Note that `triage_unlabeled.py` measures destination-port fanout, not validated service identities. On mixed request/reply traffic, ephemeral port counts require forensic review. There is no learning or packet replay in this tool.
