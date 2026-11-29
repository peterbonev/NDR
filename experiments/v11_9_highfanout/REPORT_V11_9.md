# HF-X NDR V11.9 — Real PCAP high-fanout and 600-second history qualification

**Date:** 2026-11-29. **Status:** reference implementation passed regression gates; production verdicts and physical NIC still HOLD.

## Verification

- **32/32** local regression tests passed, including C11 UBSan, repeated concurrent update tests, safe scope recycling with atomic combined state/refcount, high-fanout HLL estimate bounds, short/long sliding window boundaries and a deliberately incomplete fragmented UDP datagram.
- **15/15 real user-provided captures** parsed successfully: **615,437 packets** reconciled with previous V11.2/V11.8 record counts and both independent processing tracks. Zero application slot-pool drops in the diagnostic configuration.
- **615,430 decodable IP records** entered host/protocol history; **zero host-history attribution misses** with the configured 512-host capacity in this corpus. Seven records lack usable decoded IP headers.
- **218,688 port-bearing packets** were assigned exact-service history; **73,124 port-bearing packets** could not be assigned to an exact-service slot and remained accounted in parent-host history. These are **coverage limitations**, not missing captured packets. Other valid host records do not have usable TCP/UDP ports, including ICMP and non-first fragments.
- The three consecutive CAIDA files were concatenated offline (PCAP record bytes unchanged, single compatible header) and scanned as a **409,073-packet** trace. Both reorder tracks counted 409,073; zero pool drops and zero host-history misses. The top ICMP parent had 204,641 packets in its final per-parent 600-second window. This is a per-host/protocol measure, not the global peak 600s packet count.
- The spoofed SYN flood file retained one high-volume TCP/25565 service without assuming standard ports. The synthetic **3,200 destination-port** trial retained all 3,200 host-level packets with explicit exact-service saturation; port cardinality remained an HLL estimate.

## New evidence fields

Each exact service or host report provides statistics in this order: `[1s, 5s, 10s, 60s, 600s]`. It includes packets, wire bytes, and per-600s TCP flags and fragmentation. Parent-host reports additionally expose `distinct_dst_ports_hll64_est_600`—a probabilistic estimate, not the ground truth.

All original uploaded PCAPs remain outside the repository. Reports only expose derived aggregate statistics and source filenames. The scanner can print local packet identity samples with IPs, but raw scanner outputs must not be committed.

## Engineering notes

- Capture, sorting and analysis still operate concurrently, with no stage FIFO queue and no application-level scheduler. The direct header/statistics path does not wait for watermark finalization.
- Host/port statistical ring (617s) is **separate** from the 64s packet-indexing wheel; packets are not stored for 600s.
- The eight-way fixed-table lookup uses a single atomic claim/refcount word to make scope reuse safe against concurrent lookup. CAS failures can yield reported misses rather than blocking.
- Live window query time is local monotonic time; offline `--history-clock capture` replays PCAP event timestamps to verify multiminute windows.
- The approximate port estimate is one of several independent behavioral indicators and cannot establish scan intent, DDoS, reflection origin or maliciousness.
- This is not a physical-NIC or real service-health qualification. No SSM training was performed.

## Next gates

Independent attack/benign time-window labels; qualified service-specific alarm rules and FP calibration; prioritized protected-service admission; physical-NIC AF_PACKET capture + drop accounting on the user's local host; HyperROOT append-only publication. Do not promote rate/HLL thresholds to production without evidence.
