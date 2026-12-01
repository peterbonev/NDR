# HF-X NDR V11.17 — Sorted sessions, TCP stream/HTTP1 L7

## Verdict

**OFFLINE NORMAL-MODE TCP/HTTP1 INTEGRATION: PASS for the tested cases. Production full-L7 completeness: HOLD.**

The Linux AF_PACKET live mode is deliberately not being qualified until implementation/integration milestones close. V11.17's `--l7` is an explicitly selected, read-only **classic PCAP** normal-mode implementation. It integrates with V11.16 capture/sort/analysis CAS pools; it does not replay frames into any kernel network stack. No automatic mitigation, label inference, or SSM training was added.

## Implementation

- **Full bidirectional split:** sorted packet metadata (IP version, protocol, ordered endpoint IPs/ports, direction), bounded UDP/TCP/ICMP flow table; TCP incarnation split by new SYN ISN, FIN/RST, idle expiration and stream generation. TCP and its reverse direction share one shard, with IP endpoint-pair affinity for IP fragments. SYN-only attack traffic uses compact handshake/provisional state, not an HTTP parser per spoofed source.
- **Zero-retention TCP reassembly:** every sorted packet carries an immutable PCAP frame-offset reference. A per-shard single-writer L7 analyzer reads only selected payload ranges via `pread`; pending out-of-order TCP segments hold immutable byte-range references, not stream copies. Sliding bounded 1 MiB future horizon, 64 pending references per direction, explicit HOLD on saturation. Duplicate retransmissions and conflicting overlaps are identified; differing last-segment retransmissions quarantine the stream.
- **IP fragments:** bounded 128-assembly/shard, max 64 parts/assembly; IPv4 and IPv6 Fragment-header TCP datagrams assembled as ordered immutable references. Duplicate identical parts accepted, partial/conflicting overlaps quarantined, incomplete assemblies reported. Tests include reversal, IPv6, incomplete and conflicting overlaps.
- **HTTP/1.x L7:** streaming request/response headers, extension methods, status, interim responses, pipelined messages, Content-Length, chunked framing + trailers, HEAD response semantics, CONNECT and 101 tunnel transitions, EOF-delimited response bodies; duplicate Host and conflicting TE/CL lengths are rejected. Up to 8,192 B header per direction; excessive headers explicitly rejected. Bodies are accounted byte-by-byte without retaining content. Structured bounded event records carry session ID, ordinal, direction, method/status, header count, body size, expected length and advisory non-cryptographic host/path fingerprints; fingerprints are not exposed in the public report.
- **Alarm safety:** sessions encountering header-only attack windows are made incomplete, never reconstructed across a skipped payload gap.
- **Timestamp semantics:** local capture receive time remains packet ID authority; offline proof replay explicitly orders by original PCAP timestamps with a 1-hour diagnostic watermark to make historical results deterministic. The live design still uses 10s/15s concurrent tracks, not this offline 1-hour setting.
- **Concurrency:** no new packet queues, scheduling layer or synchronization mutex; analysis track 0 is sole writer of the L7 state per shard, track 1 independently accounts packet evidence. Full captured packet payload is not copied into CAS packet slots.

## Test results

- **128/128 Python tests passed** (106 prior V11.16 tests + 22 V11.17 tests), with native and UBSan component binaries passing. `make all ubsan integration_build test_root test_ipc test_claim test_mailbox test_proof` passed.
- **15/15 real captures** processed, all **615,437 packets** reconciled on both sorter/analysis tracks, **zero diagnostic slot drops** at the chosen pool capacity (262,144 slots). This is a capacity-configured offline run, not a sustained NIC throughput measurement.
- **164,065 TCP packet records**, **140,897 TCP control-only observations**, **819 stateful TCP payload sessions**, **286 HTTP requests**, **271 HTTP responses**, **269 request/response pairs**, **557 bounded HTTP metadata events**.
- **19,487 bounded generic-flow attribution overflows**. These are exact-flow coverage gaps, not packet losses, and remain visible by design. **0 HTTP-session table overflows** in the diagnostic configuration.
- **35,978 observed fragmented-IP records**, largely non-TCP; the supplied corpus did not contain a qualifying completed fragmented TCP HTTP datagram. Fragmented TCP correctness was tested independently on generated IPv4/IPv6 packet fixtures, not claimed on these real captures.
- **0 proven real-world attacks**. Existing attack candidates remain unqualified; TCP/HTTP parsing is not equivalent to maliciousness verdicts.

## Important gaps and limitations

1. `--l7` is currently file-backed and rejects live `--iface`. The physical-NIC packet path still needs a bounded, generation-safe payload slab/segment-reference implementation for full normal-mode acquisition; that implementation must be completed **before** local NIC testing.
2. HTTP/2 binary framing/HPACK, HTTP/3/QUIC, TLS decryption, content decompression, WebSockets and arbitrary application protocols are outside this HTTP/1.x implementation. CONNECT/101 traffic switches to a tunnel state without payload execution.
3. TCP sequence overlap comparison is bounded; some overlapping non-adjacent, already-delivered segments cannot be reverified from retained history. They remain a potential evasion-evidence gap. IP fragment overlapping conflicts are quarantined. Late historical PCAP order beyond the configured watermark is recorded but cannot be made retroactively complete.
4. Exact generic flow tracking is capacity-bounded, and saturated high-fanout captures have explicit attribution misses. Source IPs are not promoted to known attackers.
5. The source format is classic PCAP (including classic-PCAP content misnamed `.pcapng`). Genuine PCAPNG binary parsing requires a distinct reader.
6. HTTP events are held in a bounded in-memory arena; authoritative durable HyperROOT root absorption and an authenticated publication link remain separate work.
7. Proof/accuracy is independent: no source capture filenames, HTTP method frequencies or candidate gates constitute third-party packet-aligned labels.

## Reproduction

```sh
make all ubsan integration_build test_root test_ipc test_claim test_mailbox test_proof
python3 -m unittest discover -s tests -q
./build/ndr_live_pools --pcap /path/to/capture.pcap --l7 --sort-clock capture \
   --reorder-ms 3600000 --slots 262144 --shards 4 > l7.json
python3 tools/run_real_l7.py --root /path/to/15-pcap-corpus \
   --bin build/ndr_live_pools --output reports/v11_17_corpus.json
```

The 1-hour watermark above is strictly for deterministic **offline** test reproducibility; it is **not** the live latency policy. The production per-incident header-only path remains as in V11.16; source IP/port memories are not persistent attack knowledge.
