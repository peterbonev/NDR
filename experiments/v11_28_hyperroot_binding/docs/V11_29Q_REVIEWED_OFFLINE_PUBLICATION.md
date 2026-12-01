# NDR V11.29Q — exact replay capture / independent reviewer publication gate

Date: 2026-12-01.
Status: ACTUAL_SYNTHETIC_REVIEWED_OFFLINE_PUBLICATION_PASS / REAL_CORPUS_HOLD.
Parent NDR 46a12405d167bc1c8c6979edbaf08e06a6a78318; pinned HyperROOT K 2507b7ebbb98e1fd4dadf7531364b0a0569af14e.

## Correction to P
The P laboratory control integration fixture independently reviewed a two-packet trace while the engine replayed a different 4800-packet file. Its native transport/publication/recovery results remain valid, but they do not prove exact source capture identity. Q's actual positive test regenerates only the synthetic lab evidence fixture against the exact 4800 replayed records; no real attack truth is inferred.

## Q contract
Use tools/run_offline_publication_v1129q.py as the reviewed offline entrypoint. The existing L/M wrappers remain historical test/compatibility paths, not Q-qualified production entrypoints. The L wrapper has an optional review-gate hook; absent the hook its behavior is unchanged. No engine or HyperROOT authority source changes. The Q wrapper requires a distinct private runtime identity and a deterministic claim socket in the new private run directory. The detached reviewer/issuer uses existing claim / independent review / permit / submit workflow separately. Q never generates or signs reviewer attestations or permits, never submits permits, never activates live mitigation.

Choose exactly one explicit mode:
- One or more --bundle arguments and --review-trust (out-of-band independently provisioned trust registry). Require exactly one admitted permit per distinct declared certificate and no unexpected or duplicate certificate. This strict policy is a Q decision, not a general multi-incident scheduling policy.
- --expect-no-evidence, with no bundle or reviewer trust. Require zero admitted records; zero is not a benign classification.

Preflight independently inventories complete nonempty source, rejects truncated captures, computes the exact replay SHA-256, verifies every bundle using the existing independent V11.13 reviewer/impact verifier and matches capture digest, candidate digest, certificate digest and canonical vector/target. The current reviewer packet verifier supports classic PCAP for positive review, not PCAPNG; unsupported positive review fails closed. Private runtime key, issuer public key and review trust registry are pinned by content and file identity; runtime identity must differ from issuer. The engine is invoked in capture-clock offline mode with both existing control sockets. After successful engine exit, independent source inventory/clock checks, export geometry and full boot/journal validation, Q rechecks capture, identities, trust, and certificates. It independently verifies signed closed root/journal using inspect_root_export and checks each admitted permit's certificate/candidate/capture and target bytes. Any missing, duplicate or unlisted certificate holds before the native publisher. Closed export file fingerprints are checked across inspection. Publisher retains K validation and durability barrier.

Trust and source/export directories must be stable and private with cooperating operators; repeated path/hash/fingerprint checks do not prove safety against a non-cooperating writer racing between validation and publisher or engine opens. This wrapper does not replace authenticated trust provisioning. The existing runtime claim signature binds incident identity and caller-provided digests, not independently witnessed runtime incident start/end timestamps; matching the reviewer interval to the exact runtime episode remains a separate qualification gate. No production ground-truth, live defense, or performance claim. The conservative legacy HOLD report may mark publication_may_have_committed=true even when Q rejects pre-publication; tests inspect the forest and absence of publisher output directly.

## Executed on temporary cloud workspace
NDR source from pinned archive and K's exact 20 build inputs from connector verified by Git blob hashes; 111 NDR source/test/tool/integration files verified before edits. GCC 12.2, strict C11, native OpenSSL runtime 3.0.20, Python cryptography 38.0.4. Dependencies extracted into a private temporary directory, not installed system-wide. No trading-bot project-tree changes. No GitHub Actions, scheduler, DB, mmap, kernel replay or live NIC testing.

- Three actual positive end-to-end runs (native optimized, UBSan, ASan+UBSan engine): 4800 packets and one signed record staged/published each, native lookup success after reopen, run-dir reuse denied with unchanged forest. Three separate test forests with test keys; no shared production identity qualification.
- Five preflight rejection paths: mismatched reviewed capture, duplicate expected certificate, missing independent reviews, ambiguous mode, shared runtime/issuer identity. Three direct identity-pin mutation checks: review trust, runtime key, issuer key; forest byte-stable, no engine launch.
- Actual native run with a signed, valid but undeclared certificate: engine durably admitted it locally; Q held before native publisher and the provisioned forest/stage was byte-stable.
- Actual explicit no-evidence replay: 4800 packets, no publication and unchanged forest.
- Previous P transport/staging/native recovery: 3/3 PASS. Independent review suite: 21/21. Capture inventory regression: four classic variants, mixed-endian multi-interface PCAPNG probe parity, nine malformed cases, five report mismatch cases and symlink rejection PASS.
- HyperROOT K library and direct native read library in P driver are native builds, not freshly sanitizer-instrumented; Q's Python path is not a C sanitizer target.
Captured output: reports/v11_29q_reviewed_offline_execution.log. All test certificates and PCAPs are generated only in private temporary test folders and are not published.

## Reproduce (trusted Linux offline checkout)
```sh
sh tools/build_engine_v1129o.sh . /tmp/q-engine
sh integrations/hyperroot/build_forest_v1129k.sh /path/to/exact-K /tmp/q-k
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I/path/to/exact-K/include tests/forest_handoff_v1129p.c -L/tmp/q-k -lforest -Wl,-rpath,/tmp/q-k -o /tmp/q-k/lookup
for mode in native ubsan asan; do
  python3 tools/test_offline_publication_v1129q.py --build /tmp/q-engine --kbuild /tmp/q-k --mode "$mode" --scenario good
done
for scenario in preflight wrong-cert empty; do
  python3 tools/test_offline_publication_v1129q.py --build /tmp/q-engine --kbuild /tmp/q-k --scenario "$scenario"
done
```

## Next gate
V11.29R: bind runtime capture-event interval and exact replay provenance to the incident claim itself, qualify multiple independently reviewed incident windows on the same capture without aliasing, then admit independently labeled real captures with trusted issuer provisioning. Real corpus, live capture, canonical ABI, adversarial concurrent file mutation, production identity provisioning and throughput remain HOLD.
