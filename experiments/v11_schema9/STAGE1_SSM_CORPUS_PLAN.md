# HF-X NDR V11 — Stage 1 attack-vector corpus plan

**Status:** design only. No SSM corpus has been trained or independently qualified by this package. This covers the 57 entries from the prior Stage 1 working inventory, not every possible denial-of-service or network attack.

## Goal and scope

Build a **behavior-first** schema-9 sequence corpus to test whether SSM adds independent recall on validated deterministic blind spots. HF-X is the persistent evidence store; SSM remains a temporal context evaluator, not a raw-PCAP signature memorizer.

## Primary vector cohorts (exclusive membership for inventory accounting)

| Vector | Mechanism | Entries | Inputs | Negative lookalikes |
|---|---|---|---|---|
| **G01** Direct volumetric flooding and distribution | bandwidth and victim dispersion | A01, A02, A03, A04, A05, A06, A07, A08 | bps,pps,protocol mix,burst shape,distinct sources,distinct destinations,destination spread | backups,software updates,CDN flash crowds |
| **G02** TCP control and connection-state exhaustion | connection table and transport state | B01, B02, B03, B04, B05, B06, B07, B08 | syn rate,syn ack rate,handshake completion,tcp flags,active flows,flow churn,rst rate,unmatched acks | connection pool churn,legitimate retries,server restarts |
| **G03** Packet, fragment, and transport-stream integrity | protocol parsing and stream integrity | B09, B10, B11 | fragment rate,fragment overlap,fragment timeout,invalid header rate,tcp overlap conflicts,sequence gaps | MTU changes,path reordering,benign retransmissions |
| **G04** Reflection and amplification | response-origin asymmetry and victim fan-in | C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11, C12, C13 | request response ratio,unsolicited response rate,service protocol,response size,distinct responders,destination concentration | legitimate DNS cache miss,service discovery,NTP sync |
| **G05** High-rate application and service exhaustion | application request rate and server progress | D01, D08, D09, D10, D11, D12, D13, D14, D15 | request rate,response rate,error rate,request response bytes,distinct resources,service queue proxy,session completion | flash sales,monitoring probes,scheduled jobs,legitimate API bursts |
| **G06** Low-and-slow application resource holding | time-under-progress and occupied sessions | D02, D03, D04 | active held sessions,low progress duration,inter arrival gaps,bytes per open session,connection age,completion rate | slow clients,mobile network loss,long polling,large uploads |
| **G07** TLS and HTTP/2 control-plane exhaustion | expensive setup, stream churn, and protocol abuse | D05, D06, D07 | tls handshake rate,handshake completion,session reuse,stream reset rate,streams opened closed,resource cost telemetry | TLS cert rotation,client reconnects,HTTP2 normal cancellations |
| **G08** Scanning, probing, and authentication bursts | target fanout and repeated failures | E01, E02, E03, E04 | destination ports,distinct hosts,attempt rate,connection failures,auth failure rate,scan sequencing | authorized inventory scans,health checks,legitimate password failures |
| **G09** Local control-plane identity and injection anomalies | identity contradictions, spoofing, and message conflicts | E05, E06, E07, E08, E09, E10 | arp ip mac conflicts,dhcp offer authority,dns transaction conflicts,tcp overlap conflicts,tcp reset state,address identity changes | VRRP failover,gratuitous ARP,DHCP renewal,multihomed hosts |

## Important ontology corrections

- A07 (distributed flooding) and A08 (carpet bombing) are dispersion / target-spread **modifiers**. They share underlying direct-flood mechanisms and should not produce isolated attack-vector positives.
- B06, C13 and D15 are generic parent / open-set entries; do not treat them as independent signatures when a specific child mechanism is known.
- D06/D07 require decrypted HTTP/2 or trusted proxy/server telemetry. Passive encrypted TCP/TLS traces do not expose HTTP/2 stream resets.
- E04 authentication failure needs observable cleartext or server-side auth logs; E05/E06/E10 often require L2 sensor visibility.
- Different attack mechanisms may coexist in one episode: corpus labels are **multi-label** across vectors. Exclusive group assignment here describes inventory membership, not model output semantics.
- Simple attacks are **bounded-evidence**, not necessarily high-volume or short-lived. A slow service-holding event may require a long causal sequence.

## Sequence design

- Canonical events are produced by deterministic C11 packet/session parsing. Use 1-second base ticks with hierarchical 5/10/60/600-second causal rollups, plus sparse event edges for state transitions.
- Every sequence is scoped to a protected service, protected host or local network/control plane. Per-session summaries link into those scopes using ephemeral IDs; absolute attacker IP values are never direct model features.
- Preserve both event timestamp and ingest order. Compare finalization watermarks 10s and 15s on the same captured bytes and arrival schedule; never split those two versions of one episode across train/test.
- Use explicit missingness / observation masks for ciphertext, absent L2 access, skipped packets, packet truncation, detector errors and capture drops. Missing is not zero.
- Separate availability outcome labels from mechanism labels: high request rate alone proves neither malicious intent nor service exhaustion.

## Corpus admission contract

1. Register original PCAP/log source, content digest, license, packet timestamps, sensor vantage point, attack incident timeline and independent labeling method.
2. Admit a positive episode only for a documented attack interval or independently reviewed malicious transaction/flow. Do not auto-label every packet in an attack-day PCAP as malicious.
3. Admit benign-negative episodes from separately verified normal operations, including flash crowds, backups, retries, legitimate scans and infrastructure failover.
4. Mark partial visibility or uncertain evidence **unknown**, never automatically benign. Keep masked telemetry if the model can correctly abstain.
5. Build non-overlapping train/dev/test partitions by capture / day / site / attack campaign, including related packet segments and watermark versions; run leave-one-vector subtype and leave-one-site-out where data permits.
6. Freeze the deterministic detector before generating SSM training-error cohorts. Only training-side deterministic false negatives may be mined for fitting; keep test-side misses completely held out.
7. Validate predictions causally: no feature at decision time T may depend on traffic not available at T.

## Acquisition priorities and gap handling

| Priority | Cohorts | Relevant evidence sources | What not to claim |
|---|---|---|---|
| P0-1 | G01, G02, G04 | CIC-DDoS2019 raw PCAP + labels; CAIDA DDoS 2007; suitable DEF CON traces | CAIDA attack-only trace cannot establish benign FPR |
| P0-2 | G05, G06 | CIC-IDS2017 / CSE-CIC-IDS2018 PCAP + reviewed corrected flow labels, proxy/service logs | Flow CSV or timeline alone cannot prove every packet is malicious |
| P0-3 | G07 | Reviewed HTTP/2 / TLS incident captures **with server/proxy telemetry** | An encrypted TCP PCAP cannot reveal HTTP/2 stream-reset behavior |
| P1 | G03, G08, G09 | DEF CON, reviewed packet-injection captures, L2-specific captures and site-controlled benign baselines | Packet anomalies do not always imply adversarial activity |

## Proposed cohort acquisition gate (targets, not measured availability)

For core DoS vectors G01/G02/G04/G05/G06, seek at least 3 distinct capture environments and 20 independently labeled incident episodes per vector before claiming cross-environment generalization. For rare classes, report low sample coverage and avoid false accuracy claims. Preserve realistic benign prevalence in evaluation; balancing or oversampling may be restricted to training.

## SSM qualification (only after the frozen deterministic baseline)

- For each G01–G09 and the whole Stage 1 DoS-focused subset, compare deterministic-only, SSM-only diagnostic, and deterministic-plus-gated-SSM on held-out episodes.
- Report vector recall, precision, FPR, alerts per benign service-hour, detection latency at 1/5/10/60/600 second horizons, calibration/abstention, memory and CPU.
- Report 10s versus 15s reorder watermarks **paired** on the same captures and ingestion delays; also quantify late arrivals and provisional-alert revisions. Neither watermark may require delayed real-time preliminary DoS alerting.
- A schema-9 SSM passes only if it yields a reproducible net benefit on unseen capture environments and independent attack episodes, with no unacceptable increase in benign alerts, compute burden or decision latency.
- No synthetic packet generator or unverified SSM training is included at this stage. Temporal jitter/reordering can be applied to arrival timestamps solely as a clearly labeled robustness test, not as ground-truth malware generation.

## Relevant verified research references

- MITRE ATT&CK Network DoS: https://attack.mitre.org/techniques/T1498/
- MITRE ATT&CK Endpoint DoS: https://attack.mitre.org/techniques/T1499/
- CIC-DDoS2019: https://www.unb.ca/cic/datasets/ddos-2019.html
- CIC-IDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
- CAIDA DDoS 2007: https://www.caida.org/catalog/datasets/ddos-20070804_dataset/
- CIC labeling corrections: https://intrusion-detection.distrinet-research.be/CNS2022/index.html
- HTTP/2 rapid reset record: https://nvd.nist.gov/vuln/detail/CVE-2023-44487

## Reproducible validation

Run `python validate_manifest.py` to verify one-to-one coverage of all 57 historical IDs, no duplicate primary assignment and valid group counts. This validates the taxonomy manifest only, **not attack recognition or model training**.

