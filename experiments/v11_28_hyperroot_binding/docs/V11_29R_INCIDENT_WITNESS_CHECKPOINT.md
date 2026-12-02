# NDR V11.29R — append-only runtime incident witness (component checkpoint)

Date: 2026-12-02. Parent NDR 9a7def6c1ac516dea6694e073110569bbf06d3e7.
Status: WITNESS_COMPONENT_PASS / ENGINE_WITNESS_INTEGRATION_HOLD / REAL_CORPUS_HOLD.

## Why
Q binds exact reviewed capture SHA-256 to historical permits but the v1 runtime claim signs caller-supplied digests and an active target identity, not observed capture-event endpoints. Existing monitor episode reports have timestamps but lack the exact signed target generation/epoch relationship. Do not equate these independent identifiers without an explicit binding.

## Implemented
src/ndr_incident_witness.h is an isolated C11 module with preallocated records and a per-target/vector latest-index table. Each witness ID is unique within a run and is never reused. Immutable identity includes generation, epoch, vector, slot, capture digest and run nonce. OPEN first and last observed event endpoints; CLOSED immutable final endpoints. Constant-time direct read by ID, active read by slot/vector; bounded cold reads, no wait/retry in readers. Sequentially consistent atomic publication and state checks; immutable fields are read only after publication. No hot-path allocation or locking. Initialization allocates and checks lock-free atomics. Lifecycle contract is one ingress writer for the bank and arbitrary cold readers; not a multiwriter structure. Single-writer restriction is specific to the next offline qualification mode, not a change to existing live multi-ingress architecture. Destroy only after threads stop. A lifecycle error, nonmonotone timestamp, skipped epoch, overlapping same-slot/vector epochs, or exhaustion poisons the entire bank. Wrong reader identity returns an empty result without poisoning it. Per-slot/vector generation advancement requires a fresh epoch 1; same generation increments exactly once.

Interval convention: independently reviewed half-open [start,end) must contain actual observed first and last endpoints. OPEN attests a prefix only, not a final incident or continuous activity. Caller must derive the source digest from the actual stable replay file before ingest; component checks equality only. It does not hash files, sign claims, issue permits, or write persistent records. No attack classification.

## Executed locally
GCC 14.2.0, strict C11 warnings as errors, native optimized, UBSan, and ASan+UBSan. All three passed tests/incident_witness_unit.c. Each mode exercises 20,000 successive epochs and exact closed reads, concurrent cold readers, target generation reuse, different targets, source/run/epoch mismatch and interval boundaries. Separate negative lifecycle tests poison the bank for capacity exhaustion, decreasing timestamps, skipped epoch, duplicate opening and overlapping endpoints. Concurrent read counts are scheduling-dependent, not a performance benchmark. TSan and multiple ingress writers were not qualified. The local execution environment could not resolve github.com; source and log bytes were uploaded via GitHub connector, blob hashes verified against local git hash-object. ProductOS returned exhausted-credit error and no engine source archive was available locally. No engine compilation, replay or integration claimed in this checkpoint.

Reproduce from experiment directory:
```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread tests/incident_witness_unit.c -o /tmp/witness
/tmp/witness
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all tests/incident_witness_unit.c -o /tmp/witness-ubsan
/tmp/witness-ubsan
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie tests/incident_witness_unit.c -o /tmp/witness-asan
/tmp/witness-asan
```
Captured log: reports/v11_29r_witness.log.

## Mandatory remaining R integration
1. Add explicit R offline-only single-capture mode with capture-event clock, immutable source descriptor/identity and engine-computed digest; reject missing/changed source and unsupported concurrent ingestion. Retain original live path and legacy Q/P tests as compatibility only, not R-qualified.
2. Connect bank opening, observation, recovery and EOF closure to actual authoritative target generation/epoch transitions. Audit monitor recovery and active-vector publication ordering; require zero witness failures and no missing observations or overflow. Bind exact target identity while pinned; cannot use a caller-provided digest or monitor ordinal as provenance.
3. New versioned signed runtime claim must bind witness ID and observed prefix endpoints, engine-derived source digest, run nonce and existing canonical target/candidate identity. Detached issuer verifies signature and interval containment; legacy claim is rejected in R mode. No automatic proof from alerts.
4. Sign and verify a closed incident witness after ingress joins. Cold publication wrapper must require the same generation/epoch/witness ID and final interval, same source and claim, and bijective certificate-to-incident mapping. Reject overlapping ambiguous reviewed windows for the same target/vector and reused certificates. Existing 242-byte permit does not bind witness fields directly; require separately retained authenticated claim and final witness sidecar and check exact permit binding, or version the permit codec with matching native importer changes. Do not silently reinterpret legacy bytes.
5. Run native, UBSan, ASan+UBSan actual engine tests with multiple independently reviewed windows of the same capture, including stale, wrong source, wrong window, out-of-order, recovery, EOF and overflow negatives; only then close R. Real independently labeled data, trust provisioning, canonical ABI, physical NIC and production performance remain HOLD.

No changes to packet hot path, engine code, existing wrapper, HyperROOT authority or persistent ABI. No GitHub Actions, scheduler, DB, mmap, kernel replay or live mitigation.
