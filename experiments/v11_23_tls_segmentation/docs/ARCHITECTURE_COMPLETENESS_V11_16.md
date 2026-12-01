# HF-X NDR Architecture Completeness Audit — V11.16

**Status: OFFLINE INTEGRATION GATE PASS for the implemented reference modules; WHOLE-ARCHITECTURE COMPLETENESS NOT YET ACHIEVED.**

**Authority:** The protected service, protocol and attack-vector state is authoritative for incident tracking. Source IP:port observations are volatile, bounded evidence. Timestamp ordering uses the local monotonic receive clock for live and an explicitly selected source-PCAP clock for offline counterfactual checks. Unique identity also includes run nonce, source and monotonic ingestion sequence. Live physical-NIC tests are intentionally deferred until development and integration closure.

## Integrated C11 reference runtime

| Contract | Implementation / gate | Status |
|---|---|---|
| Parallel capture, sort and analysis worker pools; no FIFO packet handoff | `src/ndr_live_pools.c`, CAS slots / per-shard time wheel, dual sort tracks, 15-capture reconciliation | Offline PASS |
| Own local UTC + monotonic receive timestamp; endpoint tuple and unique sequence | PacketRecord, `--sort-clock`, ID tests | Offline PASS |
| Concurrent 10s/15s sorting, late-data accounting | bounded 64-second in-flight wheel and two analysis tracks | Offline PASS; NIC jitter unqualified |
| Lock-free bounded hot-path data structures | C11 atomics; no mutex handoff, mmap, DB, periodic application scheduler | Native/UBSan PASS (not formal lock-freedom proof) |
| High-speed alarm immediately initiates scoped header-only statistics | `ndr_scope_monitor.h`, G01/G02/G04 candidate state; attack episode and recovery metrics | Offline PASS for candidate mode; true maliciousness UNQUALIFIED |
| Exact L2/L3/L4 acquisition after alarm for supported offline PCAP | staged read VLAN/IPv4/TCP options/IPv6 extensions; skip remaining PCAP bytes | Offline PASS; unsupported/truncated headers fail to normal inspection |
| 600-second bounded service stats separate from 64-second in-flight wheel | `ndr_service_history.h`, host fallbacks on exact-service saturation | Offline PASS; exact-service misses explicit |
| Primary attack-target pool, secondary source pool and generation-safe recycling | `ndr_attack_index.h`, native/UBSan stress; no proven attacker blacklist | Offline PASS |
| Independent signed evidence -> proof permit | V11.13 qualifier, V11.14 Ed25519 bridge | Synthetic signed-certificate PASS; real certified incidents=0 |
| Runtime incident claim signing and authenticated peer transport | `ndr_runtime_claim.h`, `ndr_control_ipc.h`, `ndr_control_cli.py`, private AF_UNIX `SOCK_SEQPACKET`, peer credentials | Offline integration PASS; key provisioning needed |
| Cold 64-slot CAS mailbox, exact incident-generation checks and replay exclusion | `ndr_control_mailbox.h`, `ndr_control_runtime.h` | Offline integration PASS |
| Event-driven cold worker (no recurring polling scans) | blocking socket readiness + explicit stop pipe | Offline integration PASS |
| Durable two-stage evidence journal | HFXJ15 PREPARED/FINAL `fdatasync`, torn tail => HOLD | Offline integration PASS; crash-power-loss HW unqualified |
| Root-identified append-only signed evidence export | HFXNR16 root IDs and node IDs, chained checks, detached read-only inspector | Offline integration PASS as NDR export format; not upstream HyperROOT absorption |
| Full end-to-end live engine/issuer/socket/journal/root via actual C executable | synthetic two-review + impact fixture, dynamic target lookup, signed claim+permit | Offline integration PASS; synthetic ONLY |

## Blocking completeness gaps (must NOT be reported as complete)

1. **Upstream HyperROOT persistent root publication:** The actual `peterbonev/hyperroot` foundation `HRArena` currently allocates an in-memory arena; it has no published stable durable NDR root-ingest ABI, append-only boot record and crash-recovery contract that this runtime can invoke. `HFXNR16` is a private, signed, append-only **NDR export adapter**. It is not proof of absorption into a live HyperROOT forest. Specify/implement/import and test that ABI in both repositories before closing this gate.
2. **Full normal-mode L7 extraction and user-space TCP/HTTP reassembly:** The current metadata pipeline reads the complete PCAP frame in normal offline mode but does not parse or reassemble L7 payloads; the network-live path uses bounded header capture and is not equivalent to full L7 acquisition. Strict sandbox harness for any untrusted payload/replay still requires implementation or integration with existing audited modules. Nothing must replay malware to the kernel stack.
3. **Live hardware capture implementation/qualification:** Linux `AF_PACKET` code exists, but physical NIC privileges, bidirectional capture, fanout, loss accounting, timestamp stability, kernel snap-length policy and sustained throughput are not qualified. The owner explicitly defers this test until the software architecture is integrated.
4. **Real independent benign/malicious packet-aligned labels and service impact:** The 15 sources contain 615,437 parsed PCAP records but no independent signed service-window labels; 11 candidate episodes are not `PROVEN_ATTACK`. False-positive rate/recall, thresholds and mitigation cannot be qualified. Synthetic positive evidence only verifies code paths.
5. **Schema-9 SSM unknown-pattern recognition:** Not trained or qualified; wait for deterministic misses with independently labeled cases. HF-X memory must not be mischaracterized as the context SSM.
6. **Production external trust service:** The local runtime claim signer and issuer are validated with ephemeral synthetic keys. Production key custody, OS process isolation, trusted attestations, signer rotation, and external trust roots are not deployed. Local SO_PEERCRED authenticates a Unix user, not an operator's purpose.
7. **Production safety/throughput:** No proven long-duration throughput, CPU isolation under saturated high-fanout attack, crash consistency through actual power loss, lock-free progress under arbitrary core failure, or end-to-end memory safety proof. Test-only bypasses must not be enabled in production.

## Reproduction

```sh
make clean
make all ubsan integration_build test_ipc test_root test_claim test_mailbox test_proof
python3 -m unittest discover -s tests -q
python3 tools/full_integration_check.py \
    --root /mnt/data \
    --baseline /mnt/data/hfx_ndr_v11_2_real/capture_summary.csv \
    --require-corpus
```

**Safety invariants:** no GitHub Actions; no raw third-party PCAPs or private keys in the public repository; no automatic blocking; no kernel-network malicious PCAP replay; no DB/mmap/custom scheduler; per-service candidate statistics remain active before temporal finalization; incident proof cannot be self-generated by source-IP memories or by packet rate.

## Correct acceptance sequence

1. Offline source/build/API integration and failure injection: pass.
2. HyperROOT authoritative forest absorption and optional normal-mode user-space L7 processing: implement, integrate and pass.
3. Independent controlled impact labels and negative benign service windows: qualify deterministic thresholds and prove stable error rates.
4. Resource/24-hour saturation and crash/restart/power-failure qualification: pass before production.
5. **Only then** perform owner-approved local live NIC capture, packet-loss, bidirectional service and sustained throughput qualification.

Completion of item 1 alone does not imply items 2–5.
