# V11.31I40U.38 — native grant integration and evidence adapter

Checkpoint: U38_NATIVE_GRANT_MATRIX_PASS_NDR_GRANTED_BRIDGE_UNQUALIFIED.
P2 admission: DENIED. No main promotion.

## Executed qualification

HyperROOT exact source pin: 4edf3e443828eb6f9e891142e8beeb3f0e0519d3.
33 required native source/header/test files were recovered and checked against their Git blob identifiers. No foundation substitutes or compiler warning exemptions. GCC 14.2.0 and Clang 17.0.0, strict C11 with -Wall -Wextra -Werror -pedantic. GCC/Clang O2; Clang O1 ASan+UBSan, leak detection enabled, halt on error.

| Suite | GCC | Clang | ASan/UBSan |
|---|---:|---:|---:|
| Backing ownership | 32 | 32 | 32 |
| Publication ledger | 84 | 84 | 84 |
| Identity allocator | 170 | 170 | 170 |
| Identity binding | 67 | 67 | 67 |
| Grant-bound native ledger | 44 | 44 | 44 |
| Total | 397 | 397 | 397 |

15/15 configurations, 1191 repeated checks. Local native execution log SHA-256: 1f684088b19e0295152adb4b480cdd2d3e9a9b7586fbb5e5a7c0da9efb27c8a0.
The outstanding U37 native grant integration passed without source fixes. Native ledger/granted tests use test verifiers, not NDR packet evidence.

## New integration (not executed)

ndr_granted_bridge.h installs the existing real U32 verifier on hr_ndr_ledger_open_granted, using committed grant key and optional initial geometry. The namespace derives from verified NDR provenance/registry; no caller-supplied native identity seed or capacity. U32 absorb/close semantics retained. test_granted_bridge.c adapts U33 six fault/recovery pairs (FAST/forensic x 3 native synchronization boundaries), including actual source mutation refusal, grant reopen in fresh processes, legacy open refusal and duplicate grant provisioning refusal. Code and fixture authored but NOT compiled or run in this turn. No new real-verifier pass claim. U30/U32/U33 were not rerun against the U37 pin.

The direct Git/DNS route remains blocked, and integrity verification rejected a partially transferred NDR source bundle. No substitute or unverified file was used to claim qualification. The expanded qualification runner pins NDR source 89714e8ff77625a5ff329f28a0fe8cef7294736b and HyperROOT source above: 23 NDR + 33 HyperROOT files, 9 suites x 3 configurations (27 planned, not executed). Runner itself not yet exercised.

On a trusted Linux host with local GitHub read access to both repositories and GCC/Clang/OpenSSL development headers:
```sh
python3 development/native_recovery/I40U.38/qualify_snapshot.py fetch /tmp/u38-snapshot
python3 development/native_recovery/I40U.38/qualify_snapshot.py qualify /tmp/u38-snapshot
```
Set GH_TOKEN or GITHUB_TOKEN locally; never commit or transmit it in chat. The runner removes tokens from the build environment.

## Next gate

U39: complete the pinned expanded matrix, fix adapter/fixture defects if any, then qualify actual capture-to-attachment evidence. No global transaction dedup across native Roots is asserted. Identity ownership covers cooperating grant-bound stores, not all existing unclaimed legacy stores. Partial provisioning remains fail-closed and needs reconciliation. No real PCAP, live AF_PACKET, general forest integration, full repository build or physical power-loss qualification.
