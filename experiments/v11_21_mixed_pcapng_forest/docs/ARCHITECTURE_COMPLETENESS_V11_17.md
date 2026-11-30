# HF-X NDR architecture completeness after V11.17

**Offline classic-PCAP TCP session and HTTP/1.x L7 slice: PASS on regression cases. Whole architecture: HOLD.**

| Subsystem | Status |
|---|---|
| Simultaneous capture/sort/analysis CAS worker pools; local packet IDs | Existing V11.16 offline PASS |
| Bidirectional endpoint affinity and timestamp-ordered session splitting | V11.17 offline PASS (bounded pool) |
| TCP sequence reassembly, gaps/duplicates, FIN/RST/reuse | V11.17 offline PASS for tested cases; nonadjacent retransmission conflicts remain limited |
| IPv4/IPv6 TCP IP fragment assembly, conflicting overlap HOLD | V11.17 synthetic PASS; real-corpus positive TCP fragmentation not observed |
| HTTP/1.x request/response event metadata, streaming body framing | V11.17 offline PASS; HTTP/2, TLS and HTTP/3 not implemented |
| Attack scoped header-only → poison incomplete L7 stream | V11.17 offline PASS |
| Authenticated control IPC, signed proof, journal and NDR root export | V11.16 synthetic PASS |
| Upstream HyperROOT durable root absorption | HOLD |
| Production live full-frame AF_PACKET acquisition with lock-free payload retention | HOLD (no live test yet by owner decision) |
| Independently labeled service-window precision, recall and false-positive error | HOLD |
| Schema-9 SSM controlled unknown-pattern improvement | HOLD pending qualified deterministic misses |

A complete development declaration requires closing remaining software HOLD items before local live NIC qualification.
