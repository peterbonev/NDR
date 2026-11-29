# V11.10 — Real PCAP candidate-alarm qualification

**Result: deterministic candidate gate IMPLEMENTED; production attack detection HOLD.**

The tested V11.10 source contains an explicit opt-in G01/G02/G04 multi-signal candidate policy. No attack verdicts are inferred from filenames, and none of the 15 uploaded captures have independently reviewed, packet-aligned benign/malicious service intervals.

## Offline measured result

| Metric | Measurement |
|---|---:|
| Original PCAP/PCAP.GZ captures | 15 |
| Reconciled packet records | 615,437 |
| Packets in each reorder track | 615,437 |
| Diagnostic slot drops | 0 |
| Candidate alarm episodes | 11 |
| Post-candidate prefix-only packets | 89,114 |
| Captured bytes skipped by offline reader | 27,907,690 |
| Native/UBSan regression tests | 41/41 PASS |

## Candidate alarms by capture

| Source | Episodes | Header packets |
|---|---:|---:|
| CIC-DDoS-2019-Benign | 0 | 0 |
| CIC-DDoS-2019-SynFlood | 0 | 0 |
| CIC-DDoS-2019-DNS | 0 | 0 |
| CIC-DDoS-2019-UDPLag | 0 | 0 |
| CIC-DDoS-2019-WebDDoS | 0 | 0 |
| pkt.TCP.synflood.spoofed | 1 | 36,029 |
| amp.TCP.reflection.SYNACK | 1 | 5,564 |
| amp.UDP.DNSANY | 2 | 9,820 |
| amp.UDP.memcached.ntp.cldap | 4 | 24,292 |
| amp.UDP.snmp.src161 | 1 | 3,079 |
| pkt.ICMP.largeempty | 1 | 8,889 |
| pkt.UDP.fragmented | 1 | 1,441 |
| Three CAIDA 2007 DDoS traces | 0 | 0 |

All data above are **packet-derived evidence candidates**, not ground-truth detections. In particular a legitimate high-rate UDP stress stream can trigger the same candidate gate; a small attack trace can miss the 1s floor. Neither source-name-based sensitivity nor false-positive rate is defensible.

## Remaining gates

1. Independently labeled benign and malicious service windows, with capture vantage and packet-loss metadata.
2. Frozen thresholds and held-out day/site/capture comparisons; benign high-throughput and NAT fanout negatives.
3. Bidirectional TCP handshake/half-open validation and UDP request/response matching.
4. Qualified live AF_PACKET capture, NIC loss accounting and CPU throughput.
5. Exact header-only acquisition (currently reads a bounded prefix possibly containing payload).
6. HyperROOT append-only event publication and temporal SSM only if deterministic misses justify it.

Offline diagnostic ordering uses the source PCAP timestamps; actual live packet IDs and default ordering use local machine receive time. SSM training is HOLD.
