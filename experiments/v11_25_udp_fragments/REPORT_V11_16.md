# HF-X NDR V11.16 — Offline Integration Report

**Status:** Implemented integrated C11 runtime and detached proof control, tested against synthetic independent proof plus all 15 private PCAPs. **Development of the full NDR architecture remains incomplete** for the authoritative HyperROOT persistent-root importer, full L7 stream reassembly, independent accuracy labels and production-grade security qualification. Local live NIC test deliberately deferred.

## Key changes

1. C11 native AF_UNIX `SOCK_SEQPACKET` control socket with mode-restricted private path and OS peer credentials; signed permits go into a fixed 64-slot CAS mailbox. Invalid or saturated requests never grant proof.
2. Runtime-target discovery + Ed25519-signed incident claim tied to run nonce, target slot/generation, attack vector, incident epoch, capture digest and candidate digest. Only the issuer may independently verify the signed witness bundle and create a permit.
3. Control-enabled binary has concurrent capture/sort/analysis pools plus an independent cold worker, with the regular hot binary still not linked to OpenSSL. The cold worker is event-driven, not timer-driven.
4. Journal-bound, append-only HFXNR16 root export uses fixed 128-byte boot, 512-byte records, signed permits, deterministic root IDs, per-root `NodeID` ordinal, SHA256 chain and CRC, plus `fdatasync`. This is a private *export format*, not an upstream HyperROOT root transaction.
5. Failure during journal preparation, confirmation, or root publication results in HOLD or volatile proof revocation and degraded state. Old slabs are read-only; torn tails never self-heal or auto-promote.
6. Offline header-only mode uses staged exact L2/L3/L4 reads for supported Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP instead of a fixed 256-byte user-space read, reducing payload acquisition after an alarm.

## Test evidence

- 106 Python regression/integration tests PASS, including synthetic positive and negative Ed25519 proof cases, replay/tampering, root/journal corruption, idle control shutdown and exact-header IPv4/IPv6/VLAN/TCP-options cases.
- C11 native and UBSan unit tests PASS for mailbox, proof bridge, control IPC, runtime claim signer, root exporter, attack index, target recycling, time-wheel and 600-second history.
- 15 private, independent-source classic PCAPs: **615,437/615,437 records**, both sorter/analysis tracks reconciled, **0 diagnostic packet-pool drops**, **11 experimental G01/G02/G04 candidate episodes**, **89,114 header-only packets**, **36,230,458 captured bytes skipped** by offline file reader.
- A prior V11.15 fixed-256-byte capture skipped 27,907,690 bytes in the same corpus. Difference **8,322,768 additional captured bytes skipped** after precise header acquisition, not a measured live NIC throughput improvement.
- Complete synthetic signed control cycle: 4,800 TCP/SYN sample packets, independent two-review/impact fixture, one runtime-signed claim, one authenticated mailbox permit, one durable journal entry pair and one root-identified record. This proves integration path only; not real maliciousness.
- Real `PROVEN_ATTACK` episodes: **0**. No packet-aligned independent ground truth available for the source corpus.

## Production blockers and data quality

- Upstream `hyperroot` stable persistent-root ABI/absorption is not implemented. HFXNR16 is an NDR-exported root format, and the standalone verifier cannot modify the upstream forest.
- Full normal-mode TCP/HTTP stream reassembly and encrypted L7 policy handling are outside the current V11.16 C11 metadata engine. Sandbox replay must remain strictly isolated from the host kernel stack.
- Live `AF_PACKET` real NIC bidirectional capture/loss/performance (including exact per-scope snap length) has not been tested or qualified, **by requested sequence**.
- Candidate alarm gates have no validated precision/recall, and production automated enforcement and schema-9 SSM remain disabled.
- The C11 crypto cold worker still shares the process address space with the packet engine; no separate privileged daemon or secure key custody is provisioned. OS peer credentials alone are not authorization for source-specific proof.
- Unit/UBSan and offline corpus qualifications do not prove wait-free progress under arbitrary stalls or production 24/7 memory safety. Repeating test traces does not replace hardware and adversity measurements.

## References

- `docs/ARCHITECTURE_COMPLETENESS_V11_16.md`: authoritative gap matrix.
- `qualification/V11_15_CONTROL_CONTRACT.md`: HFXJ15 staging journal and permit semantics.
- `reports/integration_gate_v11_16.json`: machine-readable offline pass+HOLD gates.
- `reports/real_corpus_15_v11_16.json`: private-PCAP aggregate results without raw IPs.
- `tools/full_integration_check.py`: reproduction procedure.

**No GitHub Actions and no raw user-uploaded captures or private keys are packaged or published.**
