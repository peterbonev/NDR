# V11.31I40U.1 — Pinned native build recovery

Baseline: `db98aaf64457943e739ce096aaefcd7d33f17c56`.
The recovery ZIP contains 58 native source files (455770 bytes), the original I40U reference ZIP, a source manifest and a readme. All 59 payload Git blob hashes were independently recomputed in the authorized GitHub connector. Outer ZIP: 765467 bytes, blob `e81515cd9a3bb3ee87cba9557d90d9a106e04d6d`. Local-record CRCs and boundaries checked. No unresolved quoted includes in a static scan of 74 include edges; one external reference-header edge resolves to `ndr_ioc.h`. This is not a preprocessor or link qualification.

Download `V11.31I40U.1-native-source-recovery.zip` from this directory. On Linux with C11 compiler, pthreads, OpenSSL development headers and Python 3:

```
python3 recover_i40u1.py V11.31I40U.1-native-source-recovery.zip ./ndr-recovered --smoke
```

Without `--smoke` only verifies/extracts. The output must be new. No clone required, no GitHub Actions, no live capture, no authority or forensic gates bypassed. Native smoke outputs are retained under `ndr-recovered/native-smoke`. If executing in ChatGPT, attach the downloaded recovery ZIP in the conversation; this allows raw local build inputs without connector-to-container transfer.

Local validation of the recovery utility: actual I40U nested archive (237 files, 236 SHA256 checks), Python-computed tree identical to independent `git write-tree` and pinned reference tree. Six invalid ZIP path/collision cases, one symlink case, two reference archive mutations, one wrong outer bundle all rejected. The complete generated recovery ZIP exists on GitHub, not in the local container; full extraction and native smoke remain unexecuted. Local Git DNS failed; original user-uploaded repository archive was found in the project Library but raw-byte materialization denied. P0/P1 HOLD, P2 DENIED. No native runtime source changes in this stage.
