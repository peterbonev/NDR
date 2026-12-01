# V11.20 — Native capture and durable evidence contract

## Data-plane invariants

C11 CPU-first; capture, per-shard sorting and analysis run simultaneously; packet identity uses local UTC receive timestamp, endpoint tuple, protocol, run nonce and ingestion sequence. Local monotonic time powers live aging. Original capture time is retained for offline ordering and reproducibility. Interstage packet slots are bounded and use atomic state transitions; payload references hold generation-pinned leases until TCP fragments/segments release them. The 10s and 15s sort tracks must both retire a packet before metadata reuse.

For PCAPNG input, `capture_is_pcapng` recognizes the Section Header Block magic, and `ndr_ng_iterate` performs section-local byte-order recognition, IDB linktype and timestamp option validation, block length, final trailer and EPB length checks. The reader calls the standard `ingest` function with frame-file offset `EPB_start+28`, *not* with an intermediate PCAP offset. `l7_fd[]` opens the same immutable source file for `pread`; reverse-direction TCP and fragments keep the same shard affinity. A corrupt block forces `capture_errors>0`, nonzero process exit and overall INCOMPLETE status even if earlier records were analyzed.

PCAPNG block parsing reads the entire block. It is not zero-copy nor byte-precise disk header acquisition. The post-alarm policy continues to omit matching L7 parsing but may not claim physically skipped PCAPNG bytes. Memory consumption is bounded by the maximum block (16 MiB + 8192) per capture worker and existing fixed packet/fragment/session pools. Unsupported input returns HOLD rather than fabrication.

## HyperROOT evidence-root file ABI

`hr_ndr_import_verified` is an explicit **cold control** function, not in packet workers. Input: `HFXNR16` root-export file, `HFXJ15` durable admission journal, trusted raw Ed25519 public key, and private existing HyperROOT NDR output directory. Preconditions: source file lengths/canonical fields, root NodeID sequence, cryptographic record chain, signed permits, journal PREPARED/FINAL pairs and timestamps all validate. A certificate lacking independent reviewer/service-impact evidence must never be issued by the V11.13 issuer; the import API itself verifies permit+durable admission, not original reviewer ground truth.

A private directory contains independent root files `ndr_g01.bin`, `ndr_g02.bin`, `ndr_g04.bin` (fixed RootIDs `0x4e440101`, `0x4e440102`, `0x4e440104`). Each has a 128-byte boot record (`HRNDR20`, root ID, record width, trusted key digest, CRC) followed by 640-byte root-node records. Each record contains global persistent root ordinal, NodeID `(RootID << 32) | ordinal`, source boot digest, signed permit digest, full immutable 512-byte NDR provenance record and SHA-256 digest. Addresses are O(1): boot + `(ordinal - 1) * 640`; no DB, mmap, in-memory index scheduler or mutable record overwrites.

The importer validates source and existing destination before appending, acquires a non-blocking **cold-path filesystem writer lock** on the output directory, and syncs each appended record. Crash during a record yields a torn tail and HOLD on reopen; no automatic deletion/truncation. Import repeated after a completed append skips identical provenance, detects collisions and allocates new global NodeIDs only for unseen records. Cross-root appends are not atomic as a group; an interrupted *clean* prefix can be imported again idempotently.

`hr_ndr_read_record` performs one fixed-offset read and verifies the root boot, record digest, embedded source digest and Ed25519 signature. It returns **historical evidence only**. Never reuse the stored permit as live authorization. Key rotation, cross-slab compaction, arbitrary evidence roots and integration with HyperROOT's general forest walk remain separate development gates. This backend is linked separately so OpenSSL is absent from NDR's hot packet binary and HyperROOT's mathematical runtime.

## Offline acceptance

1. Native PCAPNG matches classic-PCAP metadata and L7 results on three real-capture payload sets totaling 36,097 records repacked into PCAPNG. Native negative cases reject torn trailers, mismatched linktypes and timestamp-less SPB.
2. The full inherited corpus: 15/15 classic captures, 615,437 packets in both tracks, 819 TCP sessions, 286 HTTP requests, 271 responses, 269 pairs, zero diagnostic packet-pool drops.
3. HyperROOT adapter native/UBSan tests cover signed source and journal, wrong key, bad journal, idempotent reimport, O(1) root reads, and torn destination refusal. ASan separately checks imported synthetic records and memory-backed WebDDoS.
4. No live-NIC qualification or independently confirmed malicious labels are claimed.
