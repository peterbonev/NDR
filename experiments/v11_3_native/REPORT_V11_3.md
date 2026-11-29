# HF-X NDR V11.3 — Native C11 offline evidence qualification

Date: 2026-11-29. **Status:** IMPLEMENTED REFERENCE / NOT PRODUCTION QUALIFIED.

## Real-capture execution (not simulated)

- **15/15** uploaded classic PCAPs scanned (three CAIDA `.pcap.gz` files decompressed in a local read-only pipe).
- **615,437** total PCAP records, **615,430** decoded IP packets, **7** non-IP or undecodable packets.
- Native parser versus frozen V11.2 reference: 15/15 matching total record counts, L3 parsed counts, SYN-without-ACK counts and parsed-L3 wire-byte totals.
- Local C11 unit tests: **13/13 PASS**, plus **13/13 UBSan tests PASS** (no undefined-behavior sanitizer finding reported).
- All captures: `ssm_admission=HOLD`, because no independent packet-aligned benign/malicious ground truth has been admitted.
- No packet replay, socket calls, kernel networking, live AF_PACKET capture, GitHub Actions, scheduler or neural inference.

## Heuristic evidence candidate counts

| Condition (not attack verdict) | Captures flagged |
|---|---:|
| G01: peak 1-second bucket >= 1,000 packets | 13/15 |
| G02: >=1,000 SYN-no-ACK and >3x SYN-ACK over capture | 3/15 |
| G04: source service-port hints >=1,000 and >50% of parsed packets | 3/15 |
| G04: SYN-ACK >=1,000 and >3x SYN-no-ACK | 1/15 |

**Counterexample:** `CIC-DDoS-2019-Benign.pcap` triggers the G01 packet-rate heuristic (peak 1,293 packets in one UTC-second bin). Its benign status is a filename/source claim, not verified packet labels; this is a strong reason not to deploy raw fixed thresholds as attack verdicts. Do not compute a false-positive *rate* from this sample.

**G02 example:** `pkt.TCP.synflood.spoofed.pcap` has 37,841 SYN-no-ACK packets, 37,669 observed session keys with initial SYN but no completed handshake, and zero complete handshakes within this capture. These describe packet evidence, not proof of victim resource exhaustion. The reference does not yet track 5-tuple recycling over a 600s live ring.

**G04 example:** `amp.TCP.reflection.SYNACK.pcap` triggers the SYN-ACK asymmetry candidate, while DNS/NTP/CLDAP/SNMP examples mainly trigger source-service-port patterns. No capture independently proves upstream spoofed request/response amplification factors.

## 10s and 15s watermark experiment

- Both thresholds report zero late packets by **capture-file timestamp order** for the uploaded PCAPs.
- Controlled test with file-order timestamps 100s, 111s, 98s: 10s flags one late record, 15s flags zero; this is a generated unit test only.
- PCAP does not record host-ingestion arrival times. No real network reorder-delay distribution has been measured, so production preference between 10s and 15s remains unqualified.

## Rolling window implementation distinction

The C11 scanner computes exact **retrospective peaks from sparse event-time 1-second buckets** for 1, 5, 10, 60 and 600 seconds. It does *not* implement a 600-second bounded live ring or continuous backpressure/overrun accounting; the present session table is fixed-capacity but retains full-file conversation keys, and sparse time buckets retain full-file history to enable retrospective windows.

The V11.2 Python report already measured the stitched CAIDA 900-second timeline. This C11 tool processes each CAIDA file independently; it does not claim that its per-file 600s peaks represent the stitched event. Some CAIDA packets are snaplen-truncated; do not infer missing payloads or host resource state.

## Quality gates and next engineering work

1. Introduce protected-host/service scopes and normalized graph records, not capture-global thresholds.
2. Replace retrospective sparse buckets with the C11 600s bounded circular ring and exact 10s/15s provisional/finalized watermarks.
3. Expire/recycle TCP sessions, account for loss and SYN retransmissions, and validate fragmentation/reassembly.
4. Label independent benign service windows and attack start/end boundaries; apply train/dev/test capture-family isolation.
5. Measure deterministic recall and false alerts per benign service-hour. Only after confirmed gaps, consider schema-9 SSM.

## Reproduction

Run `make test` locally. Then `python3 tools/run_all.py --root /directory/with/pcaps --output reports`.
Gzip is handled as a local decompression stream; no PCAP bytes are forwarded to a network.

**Interpretation:** This is a reproducible native-parser and candidate-evidence qualification step, NOT a calibrated intrusion detector or trained SSM.
