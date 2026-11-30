# HF-X NDR V11.15 — Qualification report

## Verdict

**PASS — bounded C11 mailbox, cryptographic permit checks and offline append-only adapter tests.**

**HOLD — external live control-plane attachment, durable HyperROOT root absorption, transactionally safe mitigation, physical-NIC throughput and independent real-world proof promotion.**

## Implemented and exercised

- 64-slot preallocated CAS mailbox, independent producer claims, explicit cold-poller ownership, bounded saturation counters, no FIFO/OS queue.
- Existing V11.14 signed permit verification shared across preflight and CAS admission; per-vector run/target/epoch/generation replay guard maintained.
- Permission-restricted O_EXCL append-only slab with 64-byte boot and CRC-protected 256-byte records, deterministic portable binary encoding.
- Durable preparation before promotion; detached final result append; conditional proof revocation and poisoned writer after forced finalization failure.
- Explicit read-only inspection: torn tail, mismatched digest, missing sequence, CRC damage, incomplete preparation => HOLD.
- OpenSSL remains linked only into cold/admin unit tests, not the capture/sort/analyze runtime.
- No unverified external permit is treated as an independently proven attack.

## Tests

- **99/99 Python regressions** (inherited 89 + 3 mailbox checks + 7 archive-inspector tests), all PASS.
- C11 native and UBSan: mailbox, proof bridge, attack index, target recycling, time-wheel and 600-second history tests PASS.
- 60 additional successive native + 20 successive UBSan mailbox executions PASS (prior to final documentation changes; no functional change afterward).
- 64 concurrently admitted producer slots with 8 producers: exactly one valid permit accepted for the same incident; remaining 63 returned REPLAY; a 65th claim rejected as capacity saturated.
- Simulated journal preparation failure: no proof promotion; simulated final-record failure: conditional revocation, poisoned arena; torn-tail inspection fails closed.
- No independent real-world proof certificate or signing key was available for admission.

## Repeated 15-capture offline corpus

- 15/15 PCAPs, **615,437/615,437** records accounted in both analysis tracks.
- **11 candidate episodes**, 0 independently proven real attack incidents.
- 89,114 packets entered experimental header-only processing; 27,907,690 captured bytes skipped.
- 19,705 source-evidence exact-entry misses (bounded attribution; not packet drops).
- No independently labeled service-window accuracy, recall or false-positive rates can be reported.
- Packet capture, sorting and analysis unchanged; new mailbox tests use **synthetic signed permits only**.

## Known limitations and risks

1. The mailbox is a **library API** and test fixture; it is not yet attached to a production control worker or an authenticated external transport. Signature validation authenticates the permit, not the transport caller.
2. `fdatasync` is on the detached cold path, not real-time. A final append failure permits a brief volatile exposure before the rollback; no automated mitigation is permitted.
3. CRC32 and 0600 permissions detect accidental damage and restrict access; they do not prove an operator or privileged process could not rewrite history.
4. Failed/damaged slabs are never repaired. Recovery requires read-only verification and a new unique slab, with no automatic incident promotion.
5. The evidence file is an append-only staging format, **not yet HyperROOT persistent publication** (no root absorption transaction, no boot table integration).
6. The 64-slot mailbox can saturate under a storm of permits. It reports capacity failure without unbounded allocation or blocking.
7. The underlying real PCAPs have unverified labels; no new malicious ground truth or live NIC throughput qualification exists.

## Next: V11.16

Integrate an authenticated local control transport, real privileged runtime-claim signing, provisioned key identity, and a HyperROOT root absorption adapter with independently validated persistent replay and crash semantics. Only later qualify service-impact evidence on real NIC traffic.
