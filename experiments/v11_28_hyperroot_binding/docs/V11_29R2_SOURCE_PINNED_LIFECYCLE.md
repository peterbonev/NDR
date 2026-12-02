# NDR V11.29R.2 — source-pinned offline incident lifecycle overlay

Date: 2026-12-02. Parent NDR e0db2fb7bbc177b545adc28ff0decda23010e0c2.
Status: SOURCE_PROVENANCE_COMPONENT_PASS / ENDPOINT_WITNESS_COMPONENT_PASS / OVERLAY_ANCHOR_VERIFICATION_PASS / ACTUAL_ENGINE_BUILD_AND_REPLAY_HOLD / SIGNED_PUBLICATION_HOLD / REAL_CORPUS_HOLD.

## Scope and implementation

R.2 is diagnostic-only, opt-in and isolated from legacy P/Q. The existing engine, attack index and O build manifest are not changed in place. The hash-pinned overlay (tools/ENGINE_V11_29R2.overlay.json) applies 19 exact, unique substitutions to two original files in a new build tree. Repository connector reads matched the two pinned original blob hashes and the generated result hashes were computed as Git blobs. This verifies transformation applicability, not C compilation. The original P/Q build can still be reproduced from its existing pinned inputs.

The new engine mode --incident-witness requires one classic PCAP, capture-event sorting/rate/history clocks, candidate gates, and no L7 external file references. It rejects legacy control and claim sockets if built with control support; the supplied R.2 build script builds without control support. No permits, signatures, HyperROOT writes or mitigation in this mode. This is a conservative stage choice, not a change to the parallel live architecture. Existing legacy mode is unchanged when using its historical binary. The R.2 overlay has not yet been compiled to establish compatibility.

The cold source guard opens a regular file with O_NOFOLLOW, fingerprints descriptor and path, computes SHA-256 with pread, and supplies the same open-file description to the classic parser via a duplicated fd. After ingress joins it rechecks the fingerprint and full digest. No hashing on each packet. R.2 rejects nonmonotone capture times, zero timestamps, truncated records, malformed/unsupported classic header geometry, and ambiguous service-port-zero versus protocol-only monitor keys. PCAPNG is intentionally not accepted in R.2.

The attack-index overlay creates and advances the witness under the pinned target's actual generation and per-vector incident epoch; on recovery it closes that exact witness. After ingress joins, it validates still-open witness identity against the pinned target and closes at EOF. Witnesses preserve the immutable canonical endpoint, not merely a recyclable slot. Quiet versus EOF reason is published with the closed state. The engine is intended to hold on source changes, lost/incomplete capture, monitor/witness capacity or count disagreement. It emits an unsigned diagnostic report only; report endpoints are observed candidate opening and latest observation, not proof of continuous activity or attack truth. A COMPLETE_UNSIGNED report alone is not a trusted certificate. Require engine success and all other qualification gates.

The source is required to remain stable with cooperating writers. The before/after digest and file identity checks do not prove resistance to a non-cooperating writer temporarily mutating data mid-replay. Production provenance and signed authorization remain separate. Single ingress writer is required specifically for this offline mode. Witness capacity is bounded by the existing episode cap (4096); saturation holds.

## Actual local execution

GCC 14.2.0, strict C11 warnings as errors, native optimized, UBSan and ASan+UBSan. Nine C executions passed (source guard, existing incident witness unit, extended endpoint/closure unit, each in all three modes). The witness regression exercised 20,000 epochs and exact closed reads per mode; concurrency read counts vary and are not performance evidence. Source test used a classic header fixture (not a full engine capture replay). Descriptor digest, parser-byte identity, unchanged verification, same-size mutation, replacement, truncation, symlink, FIFO, directory, unlink, and PCAPNG rejection passed. Endpoint history after generation reuse and quiet/EOF reason passed. Python synthetic materializer test passed, including bad inputs and output reuse. Build script shell syntax and engine test Python syntax checked. Actual source overlay transformation applied to both pinned source strings by GitHub connector, 19/19 unique anchors, two result blob hashes pinned. The local complete engine sources were not present; GitHub DNS resolution failed and ProductOS returned exhausted-credit error in previous R stage. No actual full-engine build or replay executed this turn. All local source/test/log hashes were verified via Git blob hashes during upload.

## Reproduce actual pending engine gate

From experiments/v11_28_hyperroot_binding in this checkout, on trusted local Linux:

```sh
sh tools/build_engine_v1129r2.sh . /tmp/ndr-r2-build
python3 tools/test_engine_witness_v1129r2.py --build /tmp/ndr-r2-build
```

The test is prepared, not executed. It requires three diagnostic witnesses in a single 192-record synthetic capture: two epochs on one target (quiet and EOF), plus one distinct target (EOF). It checks exact observed timestamps, endpoint and digest, and eight invalid input/configuration scenarios in each mode. Expected fixture timestamps are assertions to validate against the actual engine, not measured outcomes.

## Next mandatory gate

Run all three actual engine builds and replay tests. Check source/monitor lifecycle invariants against actual packets and report conservation, including capacity and target reuse. Do not advance to signed claims until this passes. After R.2 engine PASS, R.3 must implement versioned signed active and closed incident witnesses, exact reviewed interval containment and non-aliasing certificate mapping; R.4 then integrates the detached issuer and native publication. Independent real-corpus, production trust, adversarial concurrent file mutation, canonical ABI, physical NIC and throughput remain HOLD.

No GitHub Actions, scheduler, DB, mmap, kernel network replay, real traffic transmission, or modifications to the unrelated trading-bot project.
