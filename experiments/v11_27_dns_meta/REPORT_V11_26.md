# V11.26 — UDP checksum and section provenance

Status: TARGETED_UNIT_PASS; full engine and real corpus HOLD.

Parent 30ce1e7c51dd25b815cbd502fc3b89e7a8710228. A bounded streaming checksum over retained fragment references reads all bytes with a 512-byte scratch buffer, verifies IPv4/IPv6 pseudo-header and transport sum, and separates valid, absent IPv4, bad, unreadable and structural HOLD outcomes. No whole-datagram copy, new queue, lock or scheduler. IPv6 zero checksum remains unsupported. Bad checksum may reflect capture offload; no attack proof. IPv6 routing-header final-destination and source-routing options are not qualified by this checksum profile. Only fragmented UDP is covered. Counters retain historical checksum_verified:false as a global qualification flag; individual observations use checksum_valid/absent/bad/read_hold. The structural total includes readable, length-valid datagrams regardless of checksum status.

Local strict C11, UBSan, ASan+UBSan: 130/130 cases each (390 executions). Independent bytewise oracle tests odd/even lengths and maximum 65535-byte transport buffers, corruption, missing reads, absent checksums and wrong lengths. Tested source blob c1213851c2a81b0078ff821a2ac093c7425ee667 and test blob e916a38a47d0cf8a6500b741fc880691d32ef31d.

Source integration also widens fragment identity to capture file + PCAPNG section + interface; classic/live section zero. PCAPNG section count overflow is rejected before ingestion. New end-to-end fixtures test section isolation and valid/bad/absent checksums. This integration is not locally compiled or tested: direct GitHub checkout still DNS-blocked and original captures absent. Earlier qualification reports are historical. General session provenance, IP fragment ID reuse/timeout semantics, checksum-offload policy and full L7 DNS pairing remain HOLD. No real attack admissions, GitHub Actions, live NIC, network replay or automatic mitigation.

Next gate: execute full integrated tests and corpus, then add bounded DNS parser/correlation for both fragmented and unfragmented UDP.
