# HF-X NDR V11.5 — Real PCAP post-alarm header-only experiment

**Qualification date:** 2026-11-29. All results are from **offline file-order replay of user-provided PCAPs** with **experimental, non-calibrated alert thresholds**. No independently labeled attack verdicts, no SSM training, no live packet capture.

## Results

- 26/26 C11 reference tests PASS, including separate undefined-behavior sanitizer build.
- 15/15 real captures; 615,437 packets. Packet totals, decoded IP totals, wire-byte totals and selected capture-quality fields cross-checked against V11.4, all PASS.
- Eight selected captures configured with test alarm gates; seven **experimental evidence episodes** generated (some in the same PCAP). Other seven captures run with alarm gate off.
- Across the selected experimental runs, **76,964** packets were processed in header-only mode; the parser skipped reading **15,032,226** remaining captured payload bytes. This is I/O reduction, **not** a measured CPU throughput improvement, a network drop or an attack-detection accuracy result.
- The SYN-flood candidate has 35,405 subsequent header-only packets but zero skipped captured bytes, because their PCAP records are already shorter than the 512-byte prefix.
- The `CIC-DDoS-2019-Benign.pcap` file did not trigger the **selected** G01 service-scoped 500-pps test. This is not a measured benign false-positive rate.
- Other samples remain limited by service scope overflow: `CIC-DDoS-2019-SynFlood.pcap` 21,692 service-overflow events; `amp.TCP.reflection.SYNACK.pcap` 5,401; neither proves lack of attacks.

## Capture-specific experimental evidence

| Capture | Test vector | Uncalibrated gate (pps) | Episodes | Header-only packets | Captured payload bytes skipped |
|---|---|---:|---:|---:|---:|
| `pkt.TCP.synflood.spoofed.pcap` | G02 | 1,000 | 1 | 35,405 | 0 |
| `amp.UDP.DNSANY.pcap` | G04 | 1,000 | 1 | 7,973 | 1,296,592 |
| `amp.UDP.memcached.ntp.cldap.pcap` | G04 | 1,000 | 3 | 21,118 | 10,240,143 |
| `amp.UDP.snmp.src161.pcapng` | G04 | 1,000 | 1 | 3,079 | 347,016 |
| `pkt.ICMP.largeempty.pcap` | G01 | 500 | 1 | 9,389 | 3,148,475 |
| `CIC-DDoS-2019-Benign.pcap` | G01 | 500 | 0 | 0 | 0 |
| `amp.TCP.reflection.SYNACK.pcap` | G04 | 1,000 | 0 | 0 | 0 |
| `CIC-DDoS-2019-SynFlood.pcap` | G02 | 500 | 0 | 0 | 0 |

## Architecture gate

**Adopt** explicit `DETECTED -> HEADER_MONITOR -> QUIET_HOLDDOWN/OPEN_AT_EOF -> RESUME_FULL` policy scoped to the affected service or protocol. **Do not use the test-rate gates as operational attack detectors**. When integrating into production, only a qualified evidence rule can raise an alarm; it should freeze pre-alarm evidence, emit an immutable alert event and activate header-only handling. Time spans are uncertainty-bounded and alerts must be reproducible without storing all attacker IPs.

See `reports/v11_5_validation.csv` and `reports/v11_5_validation.json`; per-capture observations remain source-labeled `UNVERIFIED` and supervised SSM admission remains `HOLD`.
