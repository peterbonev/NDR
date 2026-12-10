# V11.31I40U — P2 entry audit and native retention fail-closed correction

Checkpoint: `I40U_AUDIT_REFERENCE_REGRESSION_PASS_NATIVE_REAL_PCAP_P2_HOLD`.

**P2 entry denied.** This is a gate audit and a native-source correction, not production qualification.

## Corrected native source

Pinned I40T main blob `19bf44710d2e9886fbc5eedec2e571b5568a6abf`, corrected blob `c468bfb74387ce56e2b83a0572b4b9fe2bd390f6`. The old main had an optional unfiltered capture retention call before packet analysis, including with IOC screening disabled. Removed that call and refuse either legacy retention capacity argument for all builds before worker creation. Ordinary bounded temporary frame-pool leases for reconstruction are not prohibited. This intentionally disables the legacy optional 600-second unfiltered evidence-retention feature until a production exact-flow authority/export owner is integrated. Forensic default and offline-only refusals remain unchanged. Two exact source anchors verified through GitHub connector, not compiled as part of full native executable. Apply locally only to pinned old main using `python3 tools/i40u_apply_native.py <native-src-directory>`; already applied on candidate branch.

## Corrected native smoke method

I40R smoke used `mixed.pcap`, which intentionally contains a malformed short packet and an IPv4 first fragment with a non-multiple-of-eight payload, while native completion rejects malformed IP/L2. Split the seven complete supported TCP/UDP frames (original records 1,2,3,4,6,7,8) and the short malformed record (9). Reference replay independently verified clean counts 4 candidate/3 miss and malformed HOLD. New local runner `tools/i40u_native_smoke.py` compiles default and IOC-enabled native executables plus reference screen and fixture journal generator. For 1 and 4 shards it requires exact input/track/shard packet and wire-byte counts, completion, history/admission conservation, zero reported losses and order regressions, expected screen counts, no authority or evidence retention. It separately requires default/explicit forensic and each legacy retention flag combination to fail closed, and malformed traffic to return incomplete with native L2/IP failure bit. Hashes inputs, executables and relevant source before and after execution. Keeps compiler and run output in a fresh directory; report is smoke-only even on success. No physical NIC, real traffic, production authority, or P2 certification. Full native execution remains NOT RUN: no native checkout in local runtime. Report checker tested on fabricated positive/negative report oracles, not fabricated engine output presented as actual.

## Local executed validation

- 18 original I40C–I40T archives: ZIP integrity and local Git blob match against remote tree; I40T 209-entry manifest and 210-file source tree match remote hash `95b39ee26b3021ffc4612727c718798597f45ba3`.
- `tests/run.sh` complete normal/scalar/ASan/UBSan regression, including inherited batch tests. Both 405-case journal fault tests pass, historical projection and all exact-key oracle suites pass. See store.log.
- Normal and ASan/UBSan: combined offline chain, admission, evaluator, provenance, history/wire keys, journal identity, durable publication, span selection, native owner delivery fixture, catalog and offline worker. Fresh TSan runs of admission and offline worker pass. Native modules exercised in harnesses, production issuer/session/parser fixtures remain.
- `tests/run_i40u.sh`: reference clean/malformed split and report checker oracle, four valid oracle reports and 46 negative cases per normal and ASan/UBSan build. Original capture and IOC journal unchanged. No new synthetic performance benchmark.

## Local execution on actual checkout

```sh
git fetch origin
git switch v11.31-ioc-offline-candidate
git pull --ff-only
python3 experiments/v11_31_ioc_reference/tools/i40u_native_smoke.py "$PWD" /tmp/ndr-i40u-smoke
```

Run only locally, never GitHub Actions. A smoke PASS is a prerequisite, not P0 closure. Real reference replay can use I40T runner, but P1 requires integrated native service-window results with independent labels, thresholds and conservation. See `evidence-I40U/qualification.json` for unresolved gates. No default forensic bypass or unfiltered retention fallback. Direct local Git/dataset DNS failed again; ProductOS execution refused due exhausted credits. Earlier archive raw-byte materialization denied (I40R). No real PCAPs or full native checkout, no claim of native compilation or production accuracy. P2 is not reached. Next stage must close blockers rather than generate another isolated benchmark.
