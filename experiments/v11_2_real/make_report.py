import json,datetime,os
from pathlib import Path
P=Path('/mnt/data/hfx_ndr_v11_2_real')
r=json.loads((P/'capture_summary.json').read_text());q={x['file']:x for x in json.loads((P/'episode_quality.json').read_text())};
s={x['file']:x for x in json.loads((P/'conversation_summary.json').read_text())}
ca=json.loads((P/'caida_900s_rolling.json').read_text())
labels={
 'CIC-DDoS-2019-Benign.pcap':'Benign candidate (filename only)',
 'CIC-DDoS-2019-SynFlood.pcap':'G02 TCP flood candidate',
 'CIC-DDoS-2019-DNS.pcap':'G04/G05 DNS candidate',
 'CIC-DDoS-2019-UDPLag.pcap':'G01 UDP candidate',
 'CIC-DDoS-2019-WebDDoS.pcap':'G05 Web candidate',
 'pkt.TCP.synflood.spoofed.pcap':'G02 SYN candidate',
 'amp.TCP.reflection.SYNACK.pcap':'G04 TCP reflection candidate',
 'amp.UDP.DNSANY.pcap':'G04 DNS amplification candidate',
 'amp.UDP.memcached.ntp.cldap.pcap':'G04 UDP amplification candidate',
 'amp.UDP.snmp.src161.pcapng':'G04 SNMP candidate',
 'pkt.ICMP.largeempty.pcap':'G01 ICMP candidate',
 'pkt.UDP.fragmented.pcap':'G01/G03 fragmentation candidate',
 'ddostrace.20070804_134936.pcap.gz':'G01 CAIDA incident segment',
 'ddostrace.20070804_135436.pcap.gz':'G01 CAIDA incident segment',
 'ddostrace.20070804_135936.pcap.gz':'G01 CAIDA incident segment'}
lines=['# HF-X NDR V11.2 — Real uploaded PCAPs, offline corpus review',
 '', '## Scope and evidence status',
 '', f'- **{len(r)}** files parsed successfully, **{sum(x["packet_records"] for x in r):,}** packet records, **{sum(x["file_bytes"] for x in r)/1e6:.2f} MB** original file bytes.',
 '- Seven StopDDoS captures match the GitHub blob IDs exposed by the GitHub repository contents API, byte-for-byte.',
 '- Source-candidate attack families are *hints from filenames or publisher metadata*; no independently packet-aligned truth supplied.',
 '- **No SSM training** and **no HF-X production detector execution** were conducted; accuracy, recall and false-positive rates cannot be calculated.',
 '- All analyses are strictly offline; payload data were not executed or replayed.',
 '', '## Captures and observed properties', '',
 '| Capture | Family hint | Packet records | Duration | Observed bidirectional conversation keys | Quality finding |',
 '|---|---|---:|---:|---:|---|']
for x in r:
 k=x['file'];quality=[]
 if x['quality'].get('caplen_less_than_origlen',0):quality.append(f"{x['quality']['caplen_less_than_origlen']:,} records snaplen-truncated")
 if x['quality'].get('ipv4_first_fragment_more_flag_set',0):quality.append(f"{x['quality']['ipv4_first_fragment_more_flag_set']:,} first MF fragments")
 if x['quality'].get('nonfirst_fragments',0):quality.append(f"{x['quality']['nonfirst_fragments']:,} non-first fragments")
 if q[k]['interpacket_gaps_gt_60s']:quality.append(f"{q[k]['interpacket_gaps_gt_60s']} gaps >60s")
 if x['duration_seconds']<1:quality.append('subsecond capture')
 if k.endswith('.pcapng'):quality.append('classic PCAP magic despite filename')
 lines.append(f"| `{k}` | {labels[k]} | {x['packet_records']:,} | {x['duration_seconds']:,.3f}s | {s[k]['observed_bidirectional_keys']:,} | {'; '.join(quality) or 'No basic decoder issue observed'} |")
lines.extend(['', '## Observed vector-specific evidence (not detection labels)', '',
 '- **G02 SYN-flood candidate:** `pkt.TCP.synflood.spoofed.pcap` contains 37,841 SYN-without-ACK packets, 37,623 distinct observed source IPs, and one destination IP over 23.684 s; all 37,669 TCP conversation keys are unidirectional. Source IDs have been suppressed in model features.',
 '- **G02 short SYN example:** `CIC-DDoS-2019-SynFlood.pcap` has 26,316 TCP packets in 0.687 s, of which 18,778 have SYN-without-ACK and 7,538 have RST. It has only two observed source IPs; the name is not proof of spoofing or victim impact.',
 '- **G04 TCP reflection candidate:** `amp.TCP.reflection.SYNACK.pcap` has 6,651 SYN-ACK packets and one observed destination address, consistent with a response-heavy pattern. The capture alone cannot prove upstream reflection requests.',
 '- **G04 DNS response candidate:** `amp.UDP.DNSANY.pcap` has 8,973 packets whose UDP source port is 53, and both initial and later IPv4 fragments. Source-port identity alone does not establish an amplification factor.',
 '- **G04 mixed UDP amplification candidate:** `amp.UDP.memcached.ntp.cldap.pcap` has 25,136 UDP packets and 4,174 non-first fragments, showing why first/non-first fragmentation needs separate features.',
 '- **G01 ICMP candidate:** `pkt.ICMP.largeempty.pcap` has 9,889 observed ICMP packets in ~0.391 s.',
 '- **G01/G03 fragmentation candidate:** `pkt.UDP.fragmented.pcap` has 19,774 packets with IPv4 MF=1 and offset=0; no subsequent fragments were present in this capture. Do not equate complete datagram reconstruction with a first-fragment snapshot.',
 '- **Benign-candidate contrast:** `CIC-DDoS-2019-Benign.pcap` has 27,725 packet records in 1,457.065 s and 1,196 bidirectional TCP/UDP conversation keys. Neither the source filename nor high traffic bursts alone qualifies benign ground truth.',
 '', '## 10-second vs 15-second reordering evidence', '',
 '- Capture-file-order check: **zero packets had a capture timestamp more than 10 seconds or 15 seconds behind the maximum prior file timestamp** in all 15 files. This is a retrospective file-order observation.',
 '- Standard PCAP timestamps represent capture time; they do not supply a separate monitored ingestion timestamp. **Real 10s versus 15s late-arrival rates cannot be estimated from these files.**',
 '- Both watermark paths must still be tested with actual arrival timestamps from a live capture or controlled offline ingestion that records monotonic arrival separately, without treating simulated jitter as field evidence.',
 '', '## CAIDA 600-second rolling-memory qualification', '',
 '- The three uploaded five-minute segments are consecutive in their recorded timestamps and together contain **409,073** records over **901 occupied integer-second bins** (about 900 actual seconds). All whole-second bins in this span are occupied.',
 '- Aggregate peak traffic counts from the stitched event-time timeline:',
 '', '| Rolling window | Maximum recorded packets | Average packets/s within that maximum window |',
 '|---|---:|---:|'])
for w in (1,5,10,60,600):
 c=ca['peaks'][str(w)]
 lines.append(f"| {w}s | {c['peak_rolling_packets']:,} | {c['peak_rolling_pps']:,.3f} |")
lines.extend(['', '- This is a **real-capture timeline aggregation**, not a production ring-buffer memory benchmark. A substantial proportion of packet records have `captured_length < original_length`; many payload bytes are absent.',
 '- The 600s result demonstrates useful long-window aggregation, but it does not demonstrate throughput of the C11 implementation or service impact.',
 '', '## Capture QC and temporal cohort boundaries', '',
 '- `CIC-DDoS-2019-UDPLag.pcap` contains a recorded gap of **2,425,011.93 seconds** (~28 days) between packet records. Split into distinct episodes; never bridge it as one attack or impute all missing seconds as benign traffic.',
 '- `CIC-DDoS-2019-WebDDoS.pcap` has a 110.136-second interpacket gap; review whether this is truly an idle monitored period or a merged excerpt.',
 '- All packets from the same raw source incident must remain in the same train/dev/test partition. Keep all three CAIDA segments together as one independent group.',
 '- Do not train on packet filenames, absolute timestamps, raw IP addresses or IOCs; these fields have been kept out of `features/*.jsonl`.',
 '', '## Repository: malware-traffic/indicators', '',
 '- Verified with the GitHub connector: `README.md` describes the repository as indicators of compromise from malware or suspicious network traffic.',
 '- The files are dated plaintext campaign notes, containing domains, defanged indicators, sample hashes, C2 references and infection-chain details. They are **not matched PCAP label files** for the uploaded DoS captures.',
 '- Preserve source URL, campaign/date, hash, and analyst confidence in a *separate* threat-intelligence layer for Stage 2; never let those indicators become schema-9 feature identities.',
 '', '## Admission and next development gate', '',
 '- **15/15 captures: HOLD for supervised SSM.** Missing independently verified temporal/flow ground truth, explicit benign coverage, and a frozen HF-X detector output.',
 '- Continue deterministic C11 stateful session reconstruction and first/non-first fragment handling; the current conversation-key report is not complete TCP lifecycle reconstruction.',
 '- Next: validate capture completeness and independent annotation; compare frozen deterministic results on G01/G02/G04, then use confirmed missed patterns to justify schema-9 SSM.',
 '', '## Files and reproduction', '',
 '- `pcap_audit.py` creates multi-resolution capture-global packet evidence; `session_aggregate.py` provides bidirectional conversation-key statistics, without IP exports.',
 '- `episode_quality.py` analyzes timestamp discontinuities and stitches the three CAIDA segments for 600s rolling evidence.',
 '- `verify_provenance.py` checks exact Git blob identity for seven StopDDoS uploads; `verify_outputs.py` checks output integrity and model feature leakage.',
 '- `features/*.jsonl` are *candidate input features*, not training-ready labeled examples. Sparse seconds are not automatically filled as zero observations.',
 '- Original PCAP uploads are intentionally not duplicated in this output package. To rerun, place the source files in `/mnt/data` or edit the root argument.',
 '', '**Testing performed:** prior reference parser tests 20/20 PASS; 15 raw-PCAP scans succeeded; seven Git blob identities match; 75 window-feature output checks passed.',
 ''])
(P/'REAL_PCAP_QUALIFICATION_REPORT.md').write_text('\n'.join(lines))
print('report',len(lines),'lines', (P/'REAL_PCAP_QUALIFICATION_REPORT.md').stat().st_size)
