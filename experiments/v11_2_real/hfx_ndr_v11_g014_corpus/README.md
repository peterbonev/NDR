# HF-X NDR V11.1 — G01/G02/G04 supervised corpus admission and reference extraction

## Actual status (not a training result)

- **29 historical taxonomy entries** covered: G01 8, G02 8, G04 13; 25 are leaf attack entries, with 4 modifier/parent entries (`A07`,`A08`,`B06`,`C13`).
- Verified **offline** packet parser adds ICMP, ICMPv6, GRE, ESP and fragmented IP traffic to the earlier TCP/UDP-only decoder.
- 10s and 15s watermark filtering implemented when **real arrival timestamps** are supplied. Standard offline PCAP timestamps alone are not ingestion-delay measurements and produce **event-time only** output.
- SSM features and expert labels are kept in separate JSONL files. No raw IPs, absolute times, capture/source identifiers, labels or training split in model-input JSONL.
- Includes source acquisition research, admission gate, duplicate capture/split checks and unit tests.
- **No external G01/G02/G04 PCAP bytes or matched independent labels have been downloaded into this environment. No training has run.** The current Python pipeline is a limited reference for protocol/provenance validation; the optimized C11 ring extractor still requires implementation.

## Data prep (run in an offline environment)

1. Download approved PCAP and corresponding independent label files through their official distribution channels. Do not execute replay, attach a real network interface, or execute captured payloads.
2. Record SHA-256 of original capture, exact protected host IPs, sensor vantage, capture-group identifier, source license, expert reviewer and label document digest. Replace the values in `examples/episode_template.json`. Set `label_method` to the verified matching method **only after independent review**.
3. Extract packet facts with the strictly local classic-PCAP decoder:

```bash
python src/pcap_facts_stage1.py --pcap /secure/source.pcap \
  --output /secure/source.facts.jsonl --stats /secure/decoder_stats.json
```

4. Produce causal 1/5/10/60/600-second features, per protected host and service:

```bash
python src/schema9_prepare.py --facts /secure/source.facts.jsonl \
  --pcap /secure/source.pcap --manifest /secure/episode.json \
  --out /secure/corpus-output
```

5. Compare time finalization only for facts containing an **independently captured monotonic ingress timestamp** `arrival_ts` in the same time base as `ts` (or calibrated appropriately). The provided PCAP decoder by itself does *not* fabricate this field. Do not use the 10s/15s output path on ordinary offline PCAP facts; it will produce `features_event_time_only.jsonl` and `targets_event_time_only.jsonl` instead.
6. Run validation of independent splits, using capture group, PCAP digest, campaign/site/day and near-duplicate provenance review:

```bash
python src/schema9_prepare.py --validate-manifests /secure/manifests/*.json
python -m unittest discover -s tests -v
```

## Admission criteria

The reference gate marks `train_eligible=true` only when the PCAP SHA-256 matches the bytes supplied, a non-scenario labeling method is declared, a reviewer ID and label-document SHA-256 exist, and at least one independently classified interval exists. This is a **software eligibility gate**, not cryptographic proof that a review actually happened. Manual review remains mandatory.

Use a label interval `[start,end)` in the original capture timestamp time base. Its tick must be **fully covered** to receive a supervised target. For service-scoped attack labels, additionally set `scope_ports` (protected service ports) on the interval; otherwise service targets are unknown even if the host-level attack interval is documented. Many attacks, particularly G04 reflection, cannot be labeled per service from an attack-day timeline alone.

Separate `features_*.jsonl` (model inputs) and `targets_*.jsonl` (labels and split metadata), keyed by their local `row_index`. The corpus loader MUST use an allowlist of feature keys and never join target metadata back into training inputs. Do not train on `label_at_tick=unknown` as if benign. Train/dev/test groups must remain independent by site/day/campaign/PCAP digest; source derivatives belong to one split.

## Critical visibility limits

- G01: raw counters support UDP/TCP/ICMP/GRE/ESP metadata but **do not establish DoS impact**. Need target availability or verified incident timelines.
- G02: this prototype exports TCP flag counts. It **does not claim full connection-state or SYN-handshake qualification** until the C11 bidirectional session engine is connected.
- G04: source-port heuristics only flag probable service response traffic; they **do not prove reflection or a query-to-reply amplification factor** without both legs or extra vantage evidence.
- Fragments with unknown ports are retained under `ipfrag/0` host/scope; no fabricated TCP/UDP ports. Large snaplen truncations are retained as packet/byte metadata when IP identity is parseable, and quality counters are emitted.
- Missing capture drop counters, L2 visibility, encrypted L7 and unavailable arrival timestamps must be represented explicitly, not imputed as 0.
- The reference Python implementation bounds to 128 scopes and 3600 seconds per episode and performs bounded retrospective scans; it is **not throughput-optimized**. The C11 production path should use fixed ring buckets, deterministic append-only evidence publication into HyperROOT, no DB, no `mmap`, no scheduling, no kernel network replay in the offline harness.

## Corpus research output

`source_catalog.json` distinguishes source availability from bytes actually present. `cohort_G01_G02_G04.csv` isolates the first 29 of the frozen original 57 attack-taxonomy entries. `src/hfx_schema9_event.h` sketches a C11 evidence-frame interface for implementation; it is not a finished production engine.

**Training gate:** keep SSM training on hold until independent PCAPs, aligned ground truth, verified normal negatives and deterministic-baseline blind spots are available. Confirm that any net recall improvement on unseen episodes offsets added false alerts per benign service-hour.
