# V11.29P — actual native K handoff closure (2026-12-01)

Status: ACTUAL_ENGINE_TO_HISTORICAL_STAGING_PASS / ACTUAL_SYNTHETIC_K_NATIVE_PUBLICATION_PASS / REAL_CORPUS_HOLD.

NDR engine and tests pinned at 420a2869444dcd871a5adea090202fd21ab274fd; HyperROOT authority pinned at 2507b7ebbb98e1fd4dadf7531364b0a0569af14e.

## Executed qualification

The NDR ZIP was obtained from the pinned codeload endpoint. HyperROOT ZIP returned HTTP 404 in the execution environment; instead all 20 exact K build inputs were retrieved via the GitHub connector, and the actual bytes were independently checked using Git blob SHA-1 (including object framing). All 38 required NDR archive inputs were likewise checked against the pinned tree. 58/58 inputs matched. Existing source manifests and strict C11 build scripts were used without modification.

The previously unavailable native run was completed in a private temporary directory on a connected cloud sandbox (Debian 12, x86-64, GCC 12.2.0; runtime OpenSSL 3.0.20; Python cryptography 38.0.4). Compiler and other dependencies were downloaded and extracted into that directory, without system package installation, project-tree edits, or GitHub Actions. This is a cloud offline-fixture qualification, not a local physical-NIC test.

Executed the pinned tools/build_engine_v1129o.sh and tools/test_engine_staging_v1129p.py with --hyperroot pointing to the verified K sources. All four engine variants built. All three native handoff cases passed using actual engine IPC, independent laboratory reviewer signatures, closed export and journal, bundled historical staging, pinned K authority and native lookup. Per isolated run: 4800 synthetic packets, 259200 wire bytes, one signed G02 record staged, one native record published, exact 512-byte staging readback. Native test identity: node 18446744069414584320 (0xffffffff00000000), root 102, slab 17, offset 256, external locator 0x4e44010200000001. Retry added zero, reconciliation added zero; bytes stable and identity stable after reopen. The three engine variants and corresponding historical importers are native, UBSan, and ASan+UBSan. The K authority and direct-read library in this driver are built in native mode only; this does not constitute a fresh sanitized K authority run. The same test identity is expected across three separate laboratory forests with separate keys; not a same-owner multi-run identity test.

Per run four historical-import rejections, two direct-read rejections, three K import rejections. Native wrong-root lookup is also denied by the helper. Full captured build/handoff log: reports/v11_29p_native_k_execution.log. No private keys or packet payloads published.

## Remaining

The previous P native integration HOLD is cleared for the synthetic closed-engine path only. Real independently labeled PCAPs, production independent issuer integration, production provisioning and canonical forest ABI, actual live physical NIC capture, and broader crash/concurrency qualification remain HOLD. No real attack proven; no live permits reapplied or mitigation enabled. No changes to engine or authority source. No scheduler, database, mmap, kernel replay, or GitHub Actions.

Next recommended stage: V11.29Q — production offline wrapper/independent reviewer integration and real-corpus admission gates; retain real-corpus HOLD until independently labeled source captures are available.
