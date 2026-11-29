# HF-X NDR V10-E2 — Adversarial PCAP corpus selection (2026-11-20)

## Decision

Real adversarial packet captures now lead the V10 experiment. IoT-23v2 remains an optional secondary device-specific cohort, **not** the exclusive source. The deterministic HF-X baseline must be frozen first; schema-9 SSM stays HOLD. No OS-network-stack replay, no PCAP execution, no GitHub Actions.

## Evidence tiers and permissible claims

| Tier | Examples | Permitted outputs | Forbidden without better labels |
|---|---|---|---|
| A: independently flow-labeled | CTU-13 botnet/normal/background labeled bidirectional flow records paired to PCAP; corrected CIC-IDS flow labels where matching to source PCAP has been reviewed | 1/5/60s recall, FPR, precision, confusion matrices, coverage/unknown statistics, episode latency if an episode oracle is built | Scoring unreviewed `Background`/`Attempted` as negatives; claiming all PCAP packets match flows |
| B: incident-adjudicated (partial truth) | Malware-Traffic-Analysis exercises with answer sheets and affected-host activity | Trace-level detection, time-to-first-alert against reviewed malicious episode, missed stage descriptions, descriptive alert volume | Global recall, FP rate, TN from unlabeled activity |
| C: raw tournament attack traffic | DEF CON CTF 2018 game PCAP | Blind behavioral discovery, service-attack graphs, 1/5/60s volume/fanout/flags, analyst-reviewed candidates | Positive/negative window labels, recall, FP-rate, claims that every CTF connection is an exploit |

An *attack* scenario does not prove every packet is malicious. Tournament traffic can include game service checks, benign requests, attacker reconnaissance and unrelated activity. DEF CON score/game ticks provide context, not packet-level truth. Captures from the same CTF match, malware campaign or attack simulation stay together when building hold-outs. Never tune on a final test capture.

## First acquisition shortlist

1. **DEF CON CTF 2018** (tier C, first blind behavior stress test)
   - Official event archive: `https://media.defcon.org/DEF%20CON%2026/DEF%20CON%2026%20ctf/DEF%20CON%2026%20ctf%20packet%20captures.rar`
   - Organizer event description: `https://oooverflow.io/dc-ctf-2018-finals/`
   - Game structure: `https://oooverflow.io/dc-ctf-2018-finals/obey/`
   - Verified the organizer links to the official archive; a fetch here was rejected HTTP 403. File availability in the user's local network **not verified**. Large RAR; store raw data outside Git.
   - Score: no binary correctness metrics until independent event labels are reconstructed and reviewed.

2. **Malware Traffic Analysis, 2026-02-28 Easy As 123** (tier B, small first infection capture)
   - Case: `https://www.malware-traffic-analysis.net/2026/02/28/index.html`
   - PCAP ZIP: `https://www.malware-traffic-analysis.net/2026/02/28/2026-02-28-traffic-analysis-exercise.pcap.zip` (publisher reports 5,167,384 bytes)
   - Publisher describes NetSupport RAT traffic; answers are linked from the case. ZIP is password protected; password instructions are on the site's About page. Download failed here, so bytes have **not** been verified or processed.
   - Do **not** feed case name, known command-and-control IP or case answers into HF-X detection.

3. **Malware Traffic Analysis, 2026-11-10 The Lucky Turkey** (tier B, newer independent case)
   - Case: `https://www.malware-traffic-analysis.net/2026/11/10/index.html`
   - PCAP ZIP: `https://www.malware-traffic-analysis.net/2026/11/10/2026-11-10-traffic-analysis-exercise.pcap.zip` (publisher reports 29,164,065 bytes)
   - NetSupport RAT case with a separate answer archive. Distinct exercise case, **not** proof of independent malware family. Keep this case held out from feature/threshold selection if the 2026-02-28 case is used for calibration.

4. **CTU-13** (tier A, supervised quantitative cohort)
   - Dataset: `https://www.stratosphereips.org/datasets-overview/`
   - Download page: `https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/` (request timed out here)
   - Flow labels distinguish `Botnet`, `Normal`, `Background`. Original source describes complete PCAP for botnet and truncated packet-header PCAP for botnet/normal/background; plan join accordingly, and **do not** infer payload coverage from the truncated captures.
   - Existing IoT-23 Zeek `evaluate.py` does **not** parse CTU-13 Argus binetflow as-is. An independent adapter and packet-to-flow overlap audit are required before emitting classification scores.

5. **Corrected CIC-IDS2017 / CSE-CIC-IDS2018** (tier A only after independent join validation)
   - Original PCAP source: `https://www.unb.ca/cic/datasets/ids-2017.html`
   - Corrections and documentation: `https://intrusion-detection.distrinet-research.be/CNS2022/index.html`
   - Published work documents label, feature-generation and attack-orchestration defects. Corrected `Attempted` is **not** an independent malware class; mark `UNKNOWN` pending review or apply a frozen documented benign policy and sensitivity analysis. Never silently treat it as a positive attack.
   - Adapter must audit time zone/time alignment, 5-tuple reconstruction, replay-derived flow boundaries and label coverage.

## Updated execution order

1. Fetch 2026-02-28 sample and at least one DEF CON segment through an approved local downloader. Verify hashes, magic and capture format; store immutable originals outside repository. For RAR/ZIP, list entries and extract **only PCAP/PCAPNG**, not embedded binaries, executables or scripts.
2. Parse PCAP *as inert data*. `pcap_facts.py` currently accepts classic PCAP only; a PCAPNG input must fail closed until a verified converter is used. Count skipped fragmented and non-TCP/UDP packets. No kernel/network replay.
3. Run frozen HF-X deterministic engine **without knowing answer sheets**. Export alert JSONL with original event time; freeze engine commit and config hash.
4. For B/C traces, run `scripts/triage_unlabeled.py`; it does **not** emit recall, FPR, TN, precision or a confusion matrix. Adjudicate alerts/candidate missed service-abuse graph against independent case knowledge and, for DEF CON, any separately obtained competition event evidence.
5. For A traces, first implement a CTU-13/CIC-specific flow-to-packet adapter and verify packet join completeness, then run the existing strict 1/5/60s evaluator. FPR/recall derive **only** from independently established negatives/positives.
6. Reconstruct generalizable attack graphs from ports/services, timing, directionality, attempts, outcomes, byte volumes and cleartext L7 *where visible*. Do not memorize IPs. Compare deterministic 1/5/60s miss classes before considering any schema-9 SSM training.

## Blindness, reproducibility and safety

- Raw PCAP SHA256; separate source and annotation hashes; declared publisher, capture year, truth tier, calibration/holdout role.
- Freeze detector output before inspecting answers for the capture. Answer sheet is scorer-only evidence.
- Use a filesystem-only reader that never replays packets through TUN, TAP, AF_PACKET, local sockets or a VM guest's live network. No payload execution or malware-file extraction.
- Credentials/private information contained in captures remain sensitive and must not be published to Git or logs.
- An unrecognized packet is **unknown**, not automatically benign. Report parser coverage, missing timestamps, truncated data, ambiguous evidence joins and uncertainty separately.
- No SSM training/promotion until baseline misses that require temporal context have been independently confirmed with benign counterexamples.

## Current status

Catalog/links researched; no raw attack PCAP was successfully downloaded in this environment, no live HF-X baseline output available, no empirical FPR/recall measured. Offline evaluator and unlabeled triage unit tests only.
