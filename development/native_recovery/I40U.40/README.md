# V11.31I40U.40 — independent native matrix execution evidence

Checkpoint: U40_MATRIX_EVIDENCE_RUNNER_PASS_NATIVE_EXECUTION_HOLD.
P2 admission DENIED. No main promotion.

## Implemented

qualify_matrix.py preserves the nine U38 suite definitions, three compiler configurations, strict C11 warnings, OpenSSL and fdatasync wrapping settings. It loads the U39 recovery utility from its exact pinned Git blob, which in turn loads the pinned U38 runner. It independently verifies the 56-file snapshot against the two Git object stores before executing and rechecks the bytes at the end. Each build and execution has a fresh working directory and separate output log, SHA-256 digest and return status. Compiler versions, source pins, manifest digest, compile commands and per-case outcomes are captured in report.json; partial runs remain INCOMPLETE. The runner continues after a failed case, kills the process group on timeout, and requires all 27 native configurations and final source verification to pass. Reports are local; no private HyperROOT source is copied into NDR.

## Executed locally

- U39 recovery utility selftest: 17/17 checks passed again.
- U40 evidence runner selftest: 14 attempted synthetic C configurations with expected outcomes, including GCC/Clang optimized builds and Clang ASan/UBSan, compile rejection, nonzero runtime exit, timeout, undefined behavior detection, missing compiler, successful final verification and failed final verification. All selftest assertions passed, including log digest and JSON report consistency. These are harness checks, not native NDR tests.
- Final tested source Git blob: 2e0e7a198c2b30712e6447f2f8adc8064a19cd46; exact remote blob verified at 97e150d4ecee5d48829563ca5c185a16b112bd83.
- Source SHA-256: 5d1010eeb78937e55069b7c0ed90942d9b30642e22e399478e5330a15f962352.

## Native execution on a trusted Linux host

From the NDR dev worktree, using local Git clones with the required commits and GCC, Clang and OpenSSL development headers:

```sh
python3 development/native_recovery/I40U.40/qualify_matrix.py selftest
python3 development/native_recovery/I40U.39/qualify_local_git.py export /tmp/u40-snapshot --ndr /path/to/NDR --hyperroot /path/to/hyperroot
python3 development/native_recovery/I40U.40/qualify_matrix.py qualify --snapshot /tmp/u40-snapshot --out /tmp/u40-evidence --ndr /path/to/NDR --hyperroot /path/to/hyperroot
```

Both output destinations must be new. No concurrent writers or adversarial mutation of the trusted host or Git stores are supported. Log digests are integrity records, not independent signatures or physical power-loss guarantees.

## Holds

Both direct Git remote requests again failed DNS resolution; no complete pinned source snapshot was recovered locally. The previous U39 cloud workspace quota blocker remains unresolved; no new cloud execution was attempted. HyperROOT visibility was verified private, NDR public. No private source was transferred into public NDR. The real pinned export, native matrix plan execution, grant-bound real verifier, full engine, PCAP and physical power-loss remain unqualified. 0/27 native configurations attempted in U40. No native source or fixture modifications. Do not treat harness checks as native PASS.

Next gate: U41 must actually recover the 56 pinned files and run the complete expanded matrix; no further tooling-only PASS can replace this gate.
