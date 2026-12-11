# V11.31I40U.3 — Pinned IOC reference qualification

Baseline: 2be9a9817b2d92791cfc808ec3377537572749c3. Scope: standalone reference, not the native engine or native HyperROOT ABI.
Executed locally, not through GitHub Actions.

- Seven original files recovered byte-exact (including original synthetic mixed PCAP).
- GCC 14.2 and Clang 17 scalar/SSE2, plus Clang ASan+UBSan: five configurations, all compiled with strict C11 warnings as errors.
- All 16 batch widths in every configuration: 80 mixed replays and 800 packet comparisons; five clean replays; 45 refusal cases; 145 expected command exits.
- Original fixture: ten packets, 539 wire bytes; candidate 4, miss 4, hold 1, skip 1. Identical CSV outputs across widths/configurations; identical journal SHA-256 81b81d6d5c0f45a11fef5a2c6424a1453841bdf1f4cba153621cf0bd443eb0dc.
- Additional dense reference transaction regression: 1170 assertions in each of five configurations (5850 total); all 256 final-byte keys and four page classes, commit/abort, tombstone, expiration, source multiplicity, revision rejection and historical replay.

Local evidence package: V11.31I40U.3-reference-qualification.zip
SHA256: c94fdd054485af9c793364c2c69380eb6c5d38e00ffd7e17b98ada09f013174a
Replay runner SHA256: c0d80c4fcf61f1d5cce989e5cbc9a7cab4e84b0570dc3e493cf7f52580c66b56
Replay report SHA256: e475f0e434e06a968daafae2ecd26419aca07fe782c783f1ed854fe2856edaca
Transaction report SHA256: a43108fafc88f1699713efa1bf262610092bc6144626c7c99ecfec2604d0d368

The full logs and replay runner are in the local evidence package, not this checkpoint commit. To rerun the included transaction test from repository root (new journal path required):

```sh
REF=experiments/v11_31_ioc_reference
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$REF/include" "$REF/src/ioc_root.c" "$REF/tests/i40u3_root_transactions.c" -pthread -o /tmp/i40u3-transactions
/tmp/i40u3-transactions /tmp/i40u3-new-journal.bin
```

No original runtime source changes. The full recovery archive cannot be transferred to the local build environment, so full native engine compile/link/run remains unexecuted. Constructed fixture is not a real labeled traffic benchmark. No live capture, production authority, mitigation or persistent retention activation. P0/P1 HOLD; P2 DENIED.

Checkpoint: PINNED_REFERENCE_SCREEN_PASS_FULL_ENGINE_HOLD.
