# V11.28 — HyperROOT native identity binding

Native binding and signed-fixture integration PASS; full NDR engine, native general forest persistence and real corpus HOLD. See `REPORT_V11_28.md`. The authoritative adapter is in the pinned upstream HyperROOT repository; packet-path sources are inherited unchanged from V11.27. Historical reports below are not current-stage results.

# V11.27 — DNS transaction metadata

Targeted native unit PASS; engine, synthetic PCAP tests and real corpus HOLD. See `REPORT_V11_27.md`. Run `make test_dns_meta`. Historical reports below are not current-stage results.

# V11.26 — UDP checksum and section provenance

Targeted unit PASS; engine, synthetic PCAP tests and real corpus HOLD. See `REPORT_V11_26.md`. Run `make test_udp_checksum`. Historical reports below are not current-stage results.

# V11.25 — UDP fragment structural reassembly

Current unit gate: PASS; engine, synthetic PCAP integration and real corpus HOLD. See `REPORT_V11_25.md`. Run `make test_udp_fragment` and, for full qualification, `make test`. Historical reports below are not current-stage results.

# V11.24 — bounded flow pool

Current unit gate: PASS; integrated engine and real corpus HOLD. See `REPORT_V11_24.md`. Run `make test_flow_pool`. Historical qualification reports below are not current-stage results.

# V11.23 — TLS segmentation invariance

Targeted local unit gate PASS; full integration HOLD. See `REPORT_V11_23.md`. Run `make test_tls_chunks` or `make test`. The reports below and inherited qualification scripts refer to earlier versions, not a new corpus pass.

# V11.22 update — bounded TLS metadata + HyperROOT immutable evidence-node descriptors

See `REPORT_V11_22.md`, `docs/V11_22_TLS_AND_FOREST_CONTRACT.md`, and `tools/qualify_v11_22.py`. This offline stage does not decrypt TLS, prove real-world attacks, attach to the general HyperROOT model forest, or qualify physical NIC capture.

# HF-X NDR V11.20 — Direct PCAPNG input and HyperROOT NDR evidence roots

**Qualification: offline integration PASS. Physical NIC and complete general HyperROOT forest integration remain HOLD.**

V11.20 extends V11.19 without changing the concurrent, fixed-slot C11 packet engine:

1. `src/ndr_pcapng_stream.h` parses PCAPNG sections, interfaces and timestamped EPBs *in the capture worker*; `--pcap file.pcapng` automatically detects the magic and sends each packet to the same timestamp sort and L7 analyzer used for classic PCAP. An EPB's original frame-file offset is passed to the existing `pread` TCP/IP-fragment reassembly path. No converted intermediate file, kernel replay or mmap is involved. Both 10s/15s sorting tracks remain independent.
2. A separately built synchronous HyperROOT NDR evidence module (`integrations/hyperroot/hr_ndr_absorb.c` + public C API) validates the signed root export and its matching durable journal, and absorbs authenticated historical records into append-only G01/G02/G04 root files. Every persistent record has a root-specific NodeID, a monotonic ordinal and a direct file offset. This module is **not** permitted to promote a historical permit into the live AttackTargetPool.
3. The canonical full NDR packet path, episode policy and TCP/HTTP reassembly remain unchanged; no GitHub Actions, scheduler, job queue, database or memory mapping is introduced.

## Build and verification

```sh
make all ubsan integration_build hr_ndr_bridge hr_ndr_api
make test
python3 tools/test_pcapng_native_real_v1120.py --root /mnt/data
python3 tools/run_real_l7.py --root /mnt/data --bin build/ndr_live_pools --output reports/v11_20_full_corpus.json
```

The native parser intentionally reads a complete PCAPNG EPB to validate its length, options and trailer. A post-alarm packet may be *excluded from L7 analysis* but **PCAPNG disk-read savings must not be inferred**; actual acquisition reads the complete block. The independent converter remains available for cross-checks, not required for native ingestion.

The PCAPNG profile is intentionally strict: homogeneous supported link types (Ethernet, raw IP, Linux SLL and SLL2), SHB/IDB/EPB, bounded sections and interfaces, declared timestamp resolution/offset, no timestamp-less SPB. Invalid or torn blocks result in nonzero exit and `INCOMPLETE` capture status. Some newer or vendor PCAPNG options are not yet qualified. Converted-source parity is not equivalent to independent PCAPNG-source testing.

## HyperROOT NDR evidence module

The cold-path importer is a **native HyperROOT evidence-root backend**, built independently from inference and K/V processing. It reads a closed NDR root export, the V11.15 admission journal and a 32-byte trusted Ed25519 issuer public key. It checks signatures, SHA-256 chain, checksums, journal linkage and canonical source structure before append; it never consults source-IP blacklists or guesses attack labels.

```sh
mkdir -m 700 hyperroot_ndr
./build/hr_ndr_absorb /private/NDR_root.bin /private/NDR_journal.bin /private/issuer_pub.raw ./hyperroot_ndr
```

Outputs: `ndr_g01.bin`, `ndr_g02.bin`, `ndr_g04.bin`, all owner-private files with immutable boot records. A root node is read with `hr_ndr_read_record` using `offset = 128 + (ordinal-1)*640` after validation. Repeated import of identical records is idempotent. Torn destination records or conflicting provenance cause HOLD; neither is truncated or automatically repaired. Cross-root append is not a single atomic transaction, but import can be retried after a clean partial commit.

See `docs/V11_20_NATIVE_CAPTURE_AND_HYPERROOT_CONTRACT.md` and `REPORT_V11_20.md`.

## Unfinished boundaries

- Actual physical-NIC packet-loss, AF_PACKET and sustained throughput tests are deferred until development/integration completeness is established.
- Direct PCAPNG parser lacks a large independently sourced PCAPNG corpus; currently verified with synthetic containers containing real PCAP bytes.
- The new native HyperROOT NDR evidence backend is linkable and its CLI is tested, but the general HyperROOT forest engine, node queries and live control worker have not yet been wired to call it automatically.
- Independently proven real-world attack windows remain zero. Synthetic signatures test mechanics, not maliciousness. Automatic mitigation and schema-9 SSM remain disabled.

## V11.21 addition (2026-11-30)

Native PCAPNG now handles multiple **supported** DLTs across interfaces and endian-changing sections, with per-packet interface identity. A classic PCAP conversion tool still intentionally rejects mixed DLT because classic PCAP has only one link type in its global header. The separate HyperROOT NDR evidence backend gains a verified read-only forest catalog and stable NodeID lookup. Full model-forest absorption and physical NIC qualifications remain pending. See `REPORT_V11_21.md` and `docs/V11_21_PCAPNG_FOREST_CONTRACT.md`.
