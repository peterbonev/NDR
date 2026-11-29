# V10-E1 — IoT-23v2: frozen real-evidence experiment specification

**Version:** v0.1 reference harness, 2026-11-20  
**Production verdict:** HOLD pending independent traffic and baseline implementation access.

## 1. Scientific question

How well does the frozen deterministic HF-X NDR baseline recognize previously unseen service abuse in real IoT captures, at 1 s, 5 s and 60 s resolutions, without memorizing hostile IP addresses? What persistent residual errors, if any, would justify adding a schema-9 SSM **as context holder** while retaining **HyperROOT as persistent evidence memory**?

## 2. First batch, independent physical captures

| Scenario ID | Label | Device/family | Host IP | Approx. PCAP |
|---|---|---|---|---|
| CTU-Honeypot-Capture-4-1 | Benign capture | Philips Hue | 192.168.1.132 | 4.4 MB |
| CTU-Honeypot-Capture-7-5 | Benign capture | Somfy Door Lock | 192.168.100.108 | 33 MB |
| CTU-IoT-Malware-Capture-8-1 | Malware capture | Hakai | 192.168.100.113 | 2.1 MB |
| CTU-IoT-Malware-Capture-3-1 | Malware capture | Muhstik | 192.168.2.5 | 56 MB |

The malicious *capture* is NOT a malicious label for every packet. Only expert-labeled flows are scored, using packet-to-flow matching. Malicious/Benign are accepted as binary labels; `Background`, missing, or malformed labels are unscorable. The label rules are used only for external audit (never feature extraction / detection rules). Labels are independently curated but can contain human mistakes; investigate surprising results.

These four captures are a **pilot** to validate the test protocol, not a claim of generalizable model performance. They are physical captures across devices/families, not the user's own NIC captures. For eventual train/test experiments, reserve entire held-out malware families *and* device types, avoid adjacent-day same-device overlaps, and report counts, not random flow splits.

## 3. Canonical packet fact (reference)

`{ts,src_ip,dst_ip,src_port,dst_port,proto,tcp_flags,wire_bytes,cap_bytes}`. The offline PCAP parser never executes payloads, resolves DNS, opens sockets, decodes scripts or replays packets into an OS network stack. Parser counters reveal excluded link types, non-TCP/UDP protocols, IP fragments, truncation. Original PCAP is immutable and hashed in download manifest. Parsed JSONL is separately hashed.

## 4. Independent evidence join

The Zeek flow `#fields` header determines columns. Construct `(originIP, originPort, responderIP, responderPort, protocol)` and its reverse. A packet is label-eligible only if its time falls inside exactly **one** flow's `[ts, ts + max(duration,0)]` with 5 ms parsing tolerance; multiple matches are ambiguous, and no matches are unscorable. Record match, unmatched, background and ambiguous packet counts. **Never use labels to improve the detector**; labels are read only by the scorer after baseline alert export is frozen. A join with match rate <95% is automatically held for review (this is a provisional quality threshold, not proof of correct ground truth).

The service key is `(protected-host, L4-protocol, remote-destination-port)` outbound or `(protected-host, L4-protocol, protected-local-source-port)` inbound. The host-level view aggregates services and supports horizontal port scans / cross-service abuse. Do not store external attacker IP as an identity to learn. Store external addresses only as optional short-lived forensic packet references, not persistent attack templates.

## 5. Metrics and temporal semantics

Produce *two* separate evaluations, `service` and `host`, for each **fixed, non-overlapping UTC-epoch-aligned** interval width 1, 5 and 60 s. A service-window is active if ≥1 decoded packet joins its service key. Positive if ≥1 independently matched malicious packet, negative only if ≥1 known benign packet and no malicious packet. If any included packet is unmatched, ambiguous or background, exclude that window entirely under strict mode. Record number of excluded windows. **Empty idle windows do not count as negatives.**

TP = positive window with temporally causal alert; FN = positive window without one; FP = verified-negative window with alert; TN = verified-negative window without alert. An alert before the first malicious packet in a positive window is *not* credited as detection; alert timestamp must be ≥ the first malicious packet timestamp. Alert-only windows outside the known packet/truth cohort are marked orphan (unknown), not scored as benign FPs. This prevents lookahead and falsely crediting predictions that happened before the labeled event.

- Recall: TP/(TP+FN); FPR: FP/(FP+TN); Precision: TP/(TP+FP), all **undefined** when denominator=0.
- False-positive rate is **per verified-negative active service/host window**. Also report FP alert-bearing windows per observed capture hour for the independently benign scenarios, not per all empty seconds.
- Report 1 s, 5 s, 60 s separately; do not compare raw FP *counts* across differing window widths as rates.
- Report per-capture macro and pooled micro metrics to guard against one dominant scenario hiding failure elsewhere.
- Median causal same-window alert delay is a diagnostic only; compute full episode onset latency and event-level deduplication in the next revision. Do not claim full detection-latency qualification from this version.
- Report top FNs by expert detailed label, protocol, service port, observed bytes/packets; report FPs by service and baseline alert reason. These are hypotheses, not validated attack graph identities.

## 6. Independent adjudication of missed patterns

For each high-impact FN cluster, reconstruct packet-level **graph of attack**: flow directions, service identity (port + protocol + inferred L7 when cleartext), connection attempt counts, SYN/ACK/RST behavior, distinct target ports/hosts, byte direction ratio, data volume, repeated temporal stages, and local packet references. Follow through 1→5→60 s to determine whether the missed activity becomes detectable after context accumulates. Use matched benign service patterns as counterexamples. Do not call an opaque encrypted payload an identified application-layer attack. Retain original packet evidence refs for replay; no external-IP memorization.

Classify misses: (A) parser/evidence missing, (B) labeling ambiguity, (C) static threshold/normalization defect, (D) aggregation/window boundary issue, (E) persistent temporal pattern absent from deterministic baseline, (F) genuinely indistinguishable from observed benign traffic. Only independently verified (E) is a primary schema-9 SSM candidate. Fix A-D in deterministic code first; record F as possible inherent observability limit.

## 7. Schema-9 SSM decision (NOT training in E1)

If residual class E exists after baseline repairs, freeze: input schema, capture family splits, 1/5/60 metrics, false-positive allowance, and exact deterministic baseline revision. Proposed SSM observations are *derived event facts only* (packet/byte directionality, service protocol/port, fanout, repetitions, tcp flags, L7 cleartext metadata if already parsed, gap intervals). SSM keeps short/medium temporal context across events; HyperROOT stores persistent append-only attack graph and replayable evidence references. SSM recurrence state is not HyperROOT and is not the long-term source of truth.

Blind train on separate capture families/devices; test only once on untouched held-out captures. Compare baseline vs baseline+SSM at **matched false-positive rate**, with per-capture macro recall, FN classes, service-specific FP count, inference CPU time, memory cost, and detection delay. No win on synthetic traffic alone qualifies the SSM. Disallow source IP, PCAP filename, malware-family label or labeling rules as model input. No auto-online training/promotion from test data. The binary format remains C11, fixed schema-9 version, deterministic read/evidence API, no DB/mmap/scheduler and no GitHub Actions.

## 8. Implementation boundaries and known gaps

1. The supplied Python parser is **only a test oracle**; it does not replace optimized production AF_PACKET/PCAP reader, C11 SIMD, current HF-X deterministic logic, or HyperROOT persistent publication.
2. A classic-PCAP-only parser is sufficient for this pilot if validated capture format matches; PCAPNG and unsupported link layers fail closed. IPv4/IPv6 non-first fragments are excluded and accounted for; ICMP/ARP are not scored by this narrow TCP/UDP pilot. Loss is not measured from offline PCAP as live NIC drops.
3. Zeek connection records do not provide packet-level labels natively. Interval + five-tuple matching is an attribution **approximation**; manual audit and independent parser checks are required, particularly for long sessions, repeated tuples, and 1 s boundaries.
4. The Python in-memory flow index is bounded (500,000 flow records) and intended for small pilot captures, not full 28-capture large-scale qualification. Later: streaming partition/sorted per-five-tuple evidence joins in local C11 processing (no DB, no mmap); verify identical outputs on pilot before replacing it.
5. No real IoT-23v2 binary capture was successfully downloaded in the current execution environment. No HF-X baseline source/binary or actual export was available. All real metrics therefore remain **UNMEASURED**.
6. Physical NIC AF_PACKET capture and live Docker qualification are deliberately deferred to local development. HyperROOT persistent publication remains an independent implementation gate.

## 9. Stop/go gates

- G0: source complete + SHA256 + at least two different benign device types and two malicious families.
- G1: independent packet decoder parity; label-join coverage and ambiguity reviewed for each scenario. No unexplained large unscorable percentage.
- G2: frozen deterministic HF-X output passes strict 1, 5, 60 s service and host metrics, including benign device false-positive analysis.
- G3: every material FN assigned verified root-cause class A–F; deterministic repair path exhausted before training.
- G4: only for residual class E: evaluate detached schema-9 SSM on fresh held-out captures with unchanged FP budget and measured CPU/memory cost. **No training/promotion before G0–G3.**

## Provenance

- Original dataset: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/
- Benign Hue: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-4-1/
- Benign Somfy: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-5/
- Hakai: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-8-1/
- Muhstik: https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-3-1/

## V10-E2 source-policy amendment (2026-11-20)

This V10-E1 document remains the original IoT pilot specification, not the exclusive corpus policy. **The controlling updated corpus plan is `CORPUS_V10_E2.md`.** Adversarial DEF CON and incident captures now lead the behavioral discovery stage; only independently validated flow labels may be used for precision/recall/FPR. The new `triage_unlabeled.py` tool must never be presented as a quantitative detector evaluation. The requirements for detached schema-9 SSM qualification, persistent HyperROOT graph evidence and local-only NIC capture remain unchanged.
