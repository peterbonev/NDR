# HF-X NDR V11.22 — Sorted TCP TLS metadata and immutable HyperROOT evidence descriptors

**Qualification:** CONTROLLED OFFLINE PASS (2026-11-30). **Not** complete production architecture or live physical-NIC qualification.

## Scope and implementation

- `src/ndr_tls_meta.h` parses bounded TLS record framing **only after** the sorted TCP streams have passed TCP sequence ordering, overlap comparison and retransmission accounting. It buffers at most 4,096 bytes of a handshake body per TCP direction; payload byte delivery remains reference-backed and IP fragmentation remains in the existing NDR module.
- It recognizes ClientHello and ServerHello metadata, TLS supported versions, SNI indicator/hash, ALPN indicator/hash, ECH extension indicator and opaque encrypted application-record byte counts. Both directions use the same session incarnation and shard. No decrypted application contents are inferred.
- Invalid TLS record lengths, truncated headers, conflicting/duplicate SNI, malformed extensions and handshake body overflow cause explicit malformed/partial/oversized HOLD counters. TLS non-security hashes are neither anonymization nor cryptographic evidence.
- `tls_session_samples` expose a maximum of eight bounded examples (session, service ports, presence flags and noncryptographic hashes); no plaintext SNI values, certificate bodies or application data are exported. The hashes could be reversed by dictionary attacks; treat them as sensitive telemetry.
- `hyperroot/include/hr_ndr_evidence.h` and `hyperroot/src/foundation/hr_ndr_evidence.c` now provide a **read-only immutable NDR evidence-node descriptor** with stable RootID, NodeID, O(1) root-file offset, source record digest and historical-only flag. It revalidates the signed record via the existing cold-path interface.
- HyperROOT model-forest execution and neural-source admission are unchanged. The descriptor is an **identity interoperability contract**, not general model-forest absorption or live proof authority.

## Controlled execution evidence

| Gate | Result |
|---|---|
| C11 strict warning build, UBSan, control-mode build | PASS |
| NDR Python regressions | 171/171 PASS |
| HyperROOT evidence Python tests | 10/10 PASS |
| Native TLS hostile-record test (4,095 deterministic randomized records) | PASS native, UBSan, ASan |
| ASan+UBSan integrated TLS-bearing real PCAP | PASS |
| 15 original PCAP/PCAPNG capture files; two sorted tracks | 615,437/615,437 |
| Original packet-pool drops | 0 |
| TCP sessions | 819 (unchanged) |
| HTTP requests/responses/matched pairs | 286/271/269 (unchanged) |
| Real-capture TLS ClientHello/ServerHello observations | 196/196 |
| Real-capture complete encrypted application records | 4,276 |
| Real-capture malformed TLS HOLD | 0 |
| Real-capture incomplete TLS-like HOLD | 1 |
| Repackaged native-PCAPNG record parity | 36,097 packets |
| Real `PROVEN_ATTACK` admissions | 0 |

**Source of TLS observations:** the CIC-DDoS-2019-Benign capture supplies 196 ClientHello, 196 ServerHello, 4,276 encrypted application-data records, 196 SNI indications and 350 ALPN indications. These are counts of parser observations, not proof that the capture's filename is a reliable ground-truth label.

A different capture contains one incomplete TLS-like record, which remains a hold. TLS 1.3 application data, QUIC/HTTP3, HTTP2 frames, encrypted SNI when ECH is used, certificate validation, TCP full overlap-evasion equivalence and service impact verification are not implemented or independently qualified by this stage.

**Memory bound:** 4,096-byte per-direction hello preview, already preallocated inside the existing fixed TCP session pool. No new scheduler, DB, mmap, FIFO work queue or additional hot-path OpenSSL dependency. Packet capture continues concurrently with sorting and analysis. The cold HyperROOT descriptor uses OpenSSL and synchronous reads only.

**Provenance and repeatability:** `tools/qualify_v11_22.py` executes the full tests, 15-capture corpus and three-source PCAPNG parity with exact frozen counts. The PCAPNG data were repackaged from existing classic PCAP payloads; independently sourced PCAPNG corpus qualification remains HOLD. Physical NIC remains deferred by project decision.

## Explicit remaining blockers

1. Actual general HyperROOT forest traversal, node admission and runtime memory/association integration (beyond these signed evidence descriptor roots).
2. Full encrypted/binary L7 stack (e.g. HTTP/2 binary frames and QUIC/HTTP3; ECH inner ClientHello is encrypted).
3. Independent packet-aligned benign/malicious service-impact labels, genuine proven attack-window qualification and zero-day detection evaluation.
4. Local physical-NIC AF_PACKET loss accounting and throughput/latency tests after offline development completion.

No automatic network mitigation and no unqualified schema-9 SSM training was enabled.
