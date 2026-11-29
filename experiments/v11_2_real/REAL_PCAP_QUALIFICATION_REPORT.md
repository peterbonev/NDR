# HF-X NDR V11.2 — Real uploaded PCAPs, offline corpus review

## Scope and evidence status

- **15** files parsed successfully, **615,437** packet records, **111.26 MB** original file bytes.
- Seven StopDDoS captures match the GitHub blob IDs exposed by the GitHub repository contents API, byte-for-byte.
- Source-candidate attack families are *hints from filenames or publisher metadata*; no independently packet-aligned truth supplied.
- **No SSM training** and **no HF-X production detector execution** were conducted; accuracy, recall and false-positive rates cannot be calculated.
- All analyses are strictly offline; payload data were not executed or replayed.

## Captures and observed properties

| Capture | Family hint | Packet records | Duration | Observed bidirectional conversation keys | Quality finding |
|---|---|---:|---:|---:|---|
| `CIC-DDoS-2019-Benign.pcap` | Benign candidate (filename only) | 27,725 | 1,457.065s | 1,196 | No basic decoder issue observed |
| `CIC-DDoS-2019-SynFlood.pcap` | G02 TCP flood candidate | 26,316 | 0.687s | 3,755 | subsecond capture |
| `CIC-DDoS-2019-DNS.pcap` | G04/G05 DNS candidate | 5,268 | 0.403s | 0 | 4,814 first MF fragments; subsecond capture |
| `CIC-DDoS-2019-UDPLag.pcap` | G01 UDP candidate | 22,501 | 2,425,902.973s | 0 | 1 gaps >60s |
| `CIC-DDoS-2019-WebDDoS.pcap` | G05 Web candidate | 3,104 | 1,541.346s | 146 | 1 gaps >60s |
| `pkt.TCP.synflood.spoofed.pcap` | G02 SYN candidate | 37,841 | 23.684s | 0 | No basic decoder issue observed |
| `amp.TCP.reflection.SYNACK.pcap` | G04 TCP reflection candidate | 8,000 | 0.147s | 0 | 1 first MF fragments; 1 non-first fragments; subsecond capture |
| `amp.UDP.DNSANY.pcap` | G04 DNS amplification candidate | 12,000 | 0.574s | 0 | 1,424 first MF fragments; 2,847 non-first fragments; subsecond capture |
| `amp.UDP.memcached.ntp.cldap.pcap` | G04 UDP amplification candidate | 29,462 | 0.285s | 0 | 2,943 first MF fragments; 4,174 non-first fragments; subsecond capture |
| `amp.UDP.snmp.src161.pcapng` | G04 SNMP candidate | 4,373 | 0.023s | 0 | subsecond capture; classic PCAP magic despite filename |
| `pkt.ICMP.largeempty.pcap` | G01 ICMP candidate | 10,000 | 0.391s | 0 | subsecond capture |
| `pkt.UDP.fragmented.pcap` | G01/G03 fragmentation candidate | 19,774 | 0.389s | 0 | 19,774 first MF fragments; subsecond capture |
| `ddostrace.20070804_134936.pcap.gz` | G01 CAIDA incident segment | 166,448 | 299.995s | 3,530 | 123,257 records snaplen-truncated |
| `ddostrace.20070804_135436.pcap.gz` | G01 CAIDA incident segment | 108,674 | 299.999s | 135 | 105,564 records snaplen-truncated |
| `ddostrace.20070804_135936.pcap.gz` | G01 CAIDA incident segment | 133,951 | 299.995s | 1,289 | 116,196 records snaplen-truncated |

## Observed vector-specific evidence (not detection labels)

- **G02 SYN-flood candidate:** `pkt.TCP.synflood.spoofed.pcap` contains 37,841 SYN-without-ACK packets, 37,623 distinct observed source IPs, and one destination IP over 23.684 s; all 37,669 TCP conversation keys are unidirectional. Source IDs have been suppressed in model features.
- **G02 short SYN example:** `CIC-DDoS-2019-SynFlood.pcap` has 26,316 TCP packets in 0.687 s, of which 18,778 have SYN-without-ACK and 7,538 have RST. It has only two observed source IPs; the name is not proof of spoofing or victim impact.
- **G04 TCP reflection candidate:** `amp.TCP.reflection.SYNACK.pcap` has 6,651 SYN-ACK packets and one observed destination address, consistent with a response-heavy pattern. The capture alone cannot prove upstream reflection requests.
- **G04 DNS response candidate:** `amp.UDP.DNSANY.pcap` has 8,973 packets whose UDP source port is 53, and both initial and later IPv4 fragments. Source-port identity alone does not establish an amplification factor.
- **G04 mixed UDP amplification candidate:** `amp.UDP.memcached.ntp.cldap.pcap` has 25,136 UDP packets and 4,174 non-first fragments, showing why first/non-first fragmentation needs separate features.
- **G01 ICMP candidate:** `pkt.ICMP.largeempty.pcap` has 9,889 observed ICMP packets in ~0.391 s.
- **G01/G03 fragmentation candidate:** `pkt.UDP.fragmented.pcap` has 19,774 packets with IPv4 MF=1 and offset=0; no subsequent fragments were present in this capture. Do not equate complete datagram reconstruction with a first-fragment snapshot.
- **Benign-candidate contrast:** `CIC-DDoS-2019-Benign.pcap` has 27,725 packet records in 1,457.065 s and 1,196 bidirectional TCP/UDP conversation keys. Neither the source filename nor high traffic bursts alone qualifies benign ground truth.

## 10-second vs 15-second reordering evidence

- Capture-file-order check: **zero packets had a capture timestamp more than 10 seconds or 15 seconds behind the maximum prior file timestamp** in all 15 files. This is a retrospective file-order observation.
- Standard PCAP timestamps represent capture time; they do not supply a separate monitored ingestion timestamp. **Real 10s versus 15s late-arrival rates cannot be estimated from these files.**
- Both watermark paths must still be tested with actual arrival timestamps from a live capture or controlled offline ingestion that records monotonic arrival separately, without treating simulated jitter as field evidence.

## CAIDA 600-second rolling-memory qualification

- The three uploaded five-minute segments are consecutive in their recorded timestamps and together contain **409,073** records over **901 occupied integer-second bins** (about 900 actual seconds). All whole-second bins in this span are occupied.
- Aggregate peak traffic counts from the stitched event-time timeline:

| Rolling window | Maximum recorded packets | Average packets/s within that maximum window |
|---|---:|---:|
| 1s | 1,864 | 1,864.000 |
| 5s | 7,189 | 1,437.800 |
| 10s | 13,832 | 1,383.200 |
| 60s | 54,278 | 904.633 |
| 600s | 292,072 | 486.787 |

- This is a **real-capture timeline aggregation**, not a production ring-buffer memory benchmark. A substantial proportion of packet records have `captured_length < original_length`; many payload bytes are absent.
- The 600s result demonstrates useful long-window aggregation, but it does not demonstrate throughput of the C11 implementation or service impact.

## Capture QC and temporal cohort boundaries

- `CIC-DDoS-2019-UDPLag.pcap` contains a recorded gap of **2,425,011.93 seconds** (~28 days) between packet records. Split into distinct episodes; never bridge it as one attack or impute all missing seconds as benign traffic.
- `CIC-DDoS-2019-WebDDoS.pcap` has a 110.136-second interpacket gap; review whether this is truly an idle monitored period or a merged excerpt.
- All packets from the same raw source incident must remain in the same train/dev/test partition. Keep all three CAIDA segments together as one independent group.
- Do not train on packet filenames, absolute timestamps, raw IP addresses or IOCs; these fields have been kept out of `features/*.jsonl`.

## Repository: malware-traffic/indicators

- Verified with the GitHub connector: `README.md` describes the repository as indicators of compromise from malware or suspicious network traffic.
- The files are dated plaintext campaign notes, containing domains, defanged indicators, sample hashes, C2 references and infection-chain details. They are **not matched PCAP label files** for the uploaded DoS captures.
- Preserve source URL, campaign/date, hash, and analyst confidence in a *separate* threat-intelligence layer for Stage 2; never let those indicators become schema-9 feature identities.

## Admission and next development gate

- **15/15 captures: HOLD for supervised SSM.** Missing independently verified temporal/flow ground truth, explicit benign coverage, and a frozen HF-X detector output.
- Continue deterministic C11 stateful session reconstruction and first/non-first fragment handling; the current conversation-key report is not complete TCP lifecycle reconstruction.
- Next: validate capture completeness and independent annotation; compare frozen deterministic results on G01/G02/G04, then use confirmed missed patterns to justify schema-9 SSM.

## Files and reproduction

- `pcap_audit.py` creates multi-resolution capture-global packet evidence; `session_aggregate.py` provides bidirectional conversation-key statistics, without IP exports.
- `episode_quality.py` analyzes timestamp discontinuities and stitches the three CAIDA segments for 600s rolling evidence.
- `verify_provenance.py` checks exact Git blob identity for seven StopDDoS uploads; `verify_outputs.py` checks output integrity and model feature leakage.
- `features/*.jsonl` are *candidate input features*, not training-ready labeled examples. Sparse seconds are not automatically filled as zero observations.
- Original PCAP uploads are intentionally not duplicated in this output package. To rerun, place the source files in `/mnt/data` or edit the root argument.

**Testing performed:** prior reference parser tests 20/20 PASS; 15 raw-PCAP scans succeeded; seven Git blob identities match; 75 window-feature output checks passed.
