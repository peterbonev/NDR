# HF-X NDR V11.4 — Real-PCAP scoped-ring qualification

Date: 2026-11-29. **Status:** implemented reference; real PCAP replayed read-only; NOT validated live capture or attack classification.

## Core result

- Native C11 rolling scoped evidence ring, two watermark tracks (10s / 15s), bounded per-service and per-host windows 1/5/10/60/600 seconds.
- 15 uploaded captures / **615,437** records, all cross-checked with independent frozen V11.3 parsing counts, L3 counts, wire totals and capture-quality counters.
- Three consecutive CAIDA files additionally stitched into **409,073** records with continuous 901-second span.
- Native local unit tests: **18/18** PASS in normal and UBSan builds; no GitHub Actions used.
- No independent packet-aligned labels and no SSM training; all samples remain `UNVERIFIED` / `HOLD`.

## Measured per-file scoped observations

`Peak host / service / reflection` below is the maximum one-second packet count among reported candidate scopes (not network-wide peak). Raw attack categories follow the publishers' filenames only.

| Capture | Records | Host peak 1s | Service peak 1s | Reflection-channel peak 1s | Scope overflow events | Retired scopes |
|---|---:|---:|---:|---:|---:|---:|
| CIC-DDoS-2019-Benign.pcap | 27,725 | 701 | 418 | 94 | 0 | 0 |
| CIC-DDoS-2019-DNS.pcap | 5,268 | 3,671 | 40 | 0 | 0 | 0 |
| CIC-DDoS-2019-SynFlood.pcap | 26,316 | 18,778 | 8 | 0 | 21,694 | 0 |
| CIC-DDoS-2019-UDPLag.pcap | 22,501 | 18,245 | 24 | 0 | 596 | 497 |
| CIC-DDoS-2019-WebDDoS.pcap | 3,104 | 24 | 40 | 6 | 0 | 0 |
| amp.TCP.reflection.SYNACK.pcap | 8,000 | 7,996 | 73 | 5,890 | 5,401 | 0 |
| amp.UDP.DNSANY.pcap | 12,000 | 11,209 | 5,861 | 8,354 | 0 | 0 |
| amp.UDP.memcached.ntp.cldap.pcap | 29,462 | 29,462 | 10,770 | 10,665 | 0 | 0 |
| amp.UDP.snmp.src161.pcapng | 4,373 | 4,373 | 35 | 4,079 | 1,988 | 0 |
| pkt.ICMP.largeempty.pcap | 10,000 | 7,915 | 24 | 0 | 0 | 0 |
| pkt.TCP.synflood.spoofed.pcap | 37,841 | 22,322 | 21,953 | 1 | 0 | 0 |
| pkt.UDP.fragmented.pcap | 19,774 | 19,774 | 5,441 | 0 | 0 | 0 |
| ddostrace.20070804_134936.pcap.gz | 166,448 | 1,158 | 496 | 60 | 0 | 0 |
| ddostrace.20070804_135436.pcap.gz | 108,674 | 449 | 64 | 12 | 0 | 0 |
| ddostrace.20070804_135936.pcap.gz | 133,951 | 893 | 603 | 61 | 0 | 0 |

## Evidence observations
- The StopDDoS spoofed-SYN capture has a dominant **TCP 25565** destination service: 21,953 packets in its busiest 1s, versus 22,322 packets for the target host as a whole. This is packet-volume evidence, not proof of server exhaustion.
- The `CIC-DDoS-2019-Benign.pcap` sample has an observed-host peak of 701 packets in 1s and a TCP/443 service peak of 418 packets in 1s. These are not verified benign flow labels. G01 static rate alone cannot distinguish overload from normal operations.
- In the StopDDoS DNS-ANY amplification example, a potential reflection channel (UDP/53) peaks at 8,354 packets in 1s. The source port suggests response traffic, but does not prove request spoofing or amplification.
- In the SYN-ACK reflection example, a potential TCP/80 reflection channel peaks at 5,890 packets in 1s. This file also exceeded the active scope limit, so per-service coverage is partial.
- The stitched CAIDA capture is usable to exercise a continuous 600-second ring. Its strongest reported single destination host contains 243,473 packets in a 600s peak; this must not be equated to the capture-wide 600s peak from the earlier reference.
- `CIC-DDoS-2019-UDPLag.pcap` spans approximately 28 days; idle-scope recycling occurred. It is not a continuous 600s attack episode.

## 10s versus 15s watermark comparison
- All 15 uploaded captures have zero file-order timestamps displaced by >10s or >15s. Therefore both tracks admit the same observed records in these real files. This is **not** evidence that real NIC processing will never encounter such delays.
- Controlled unit test covers a record arriving 12s behind the current maximal timestamp: excluded from 10s finalized data but retained by the 15s track. Boundary tests include 10s, 11s, 15s, 16s and fractional-second differences.

## Unresolved blockers
1. High port-fanout captures exceed 2,048 simultaneous service scopes: see nonzero overflow entries. A targeted protected-host replay and adaptive service-scoping policy are required before claiming complete per-service evidence.
2. These PCAPs do not contain host ingestion times. Real 10s/15s reorder-delay tradeoffs require live acquisition telemetry.
3. The scanner preserves aggregate ring statistics, not 600s of packet-frame bytes; optional bounded raw-packet spool is a separate implementation.
4. The per-capture output is retrospective summary *of live-style rolling state*, not a kernel/NIC implementation. TCP reassembly, connection recycling, packet-loss accounting and HyperROOT persistent publication remain unimplemented.
5. Independent benign/malicious incident and service-level labels are required before computing FPR/recall, calibrating thresholds, or training schema-9 SSM.

## Reproduce
```sh
make test
python3 tools/run_all.py --root /path/to/original/pcaps --out reports
```
Results are available in `reports/service_results_v11_4.json`, `reports/summary_v11_4.csv`, `reports/crosscheck_v11_4.json`, and `reports/caida_stitched_v11_4.json`. No packet bytes or source IPs are published in output.
