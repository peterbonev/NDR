# V11.31I40U.35 — exact-source integrated qualification

Checkpoint: U35_EXACT_SOURCE_INTEGRATED_MATRIX_PASS_GLOBAL_IDENTITY_HOLD.
P2 admission: DENIED. No main promotion.

## Source and execution

NDR source pin: 402a1d65983f2be64773d2baa2ed4cb0adf27115 (tree d0066e949676e74b2a0ac69cbb0abe17bc68f491).
HyperROOT source pin: ff9d90330ed0b9941e5a4bdba36b890b8413b465 (tree 4fb93ddca3c92fc9dac494c199a2f5b46e32946f).
Runner: NDR dev e6a854f52a4d7b2515e8cc944214354d6cc9b5de, development/native_recovery/I40U.34/qualify_snapshot.py.

Direct GitHub access from the execution container remained blocked. Source bytes were recovered via the authenticated GitHub connector, transferred into the isolated Linux x86_64 execution container, and checked against pinned Git blob identifiers. All 46 required files (21 NDR, 25 HyperROOT) passed verification. The U34 live fetch command was not run; a local manifest was assembled from the recovered verified files. No private HyperROOT source is copied into public NDR. No source patches, test weakening, compiler-warning exemptions or native implementation substitutes were needed.

Actual execution: python /tmp/u34/qualify_snapshot.py qualify /tmp/u35/snapshot
GCC 14.2.0, Clang 17.0.0, strict C11 with -Wall -Wextra -Werror -pedantic. GCC/Clang O2; Clang O1 ASan+UBSan, leak detection enabled, halt on error. Each configuration freshly compiled and executed.

## Results

| Suite | GCC O2 | Clang O2 | Clang ASan/UBSan | Total |
|---|---:|---:|---:|---:|
| Backing owner | 32 | 32 | 32 | 96 |
| U30 persistent provenance | 140 | 140 | 140 | 420 |
| U31 native ledger | 84 | 84 | 84 | 252 |
| U32 integrated ledger | 168 | 168 | 168 | 504 |
| U33 integrated fault recovery | 564 | 564 | 564 | 1692 |
| Total | 988 | 988 | 988 | 2964 |

15/15 compile-and-run configurations PASS. Counts are instrumented checks across parent and child processes, repeated across compiler configurations, not independent test cases. The native ledger test uses a test verifier; U32/U33 exercise the actual NDR verifier. No sanitizer errors reported.

Per configuration, U30: four fresh child processes at 15 checks each plus 80 parent checks. U32: two attach children at 23 checks each, two replay children at 21 each, plus 80 parent checks. U33: twelve children at 25 checks each plus 264 parent checks. U33 covers three native synchronization fault boundaries in each of two evidence modes, each followed by fresh-process recovery.

Evidence modes: FAST and forensic. The checks include exact replay and identity retention; namespace rejection without verifier invocation; refusal of mutated committed source evidence after provenance recovery; no subsequent staging after uncertain native publication; refusal of legacy opening of ledger-owned backing; and torn provenance rejection without truncation.

Terminal runner output: 15 compile-and-run configurations PASS.
Local manifest SHA-256: 3ef17337e06f3c2982f247d9115fb976cb58ccc2daed526e3b540c139b2a90fb
Local execution log SHA-256: 77b94fac7d787de3e79ba9d01b905e98a37fe8d0f9a6c2e417bc02b339832fce

## Limits and next gate

This closes the exact-source offline component/integration matrix gate only. It is not a full repository build, physical power-loss qualification, general filesystem adversarial-mutation guarantee, real PCAP benchmark, live capture test, or installation-wide identity uniqueness proof. Synchronization fault injection simulates returned EIO and fresh process reopening, not loss of volatile storage writes. The local manifest is an integrity record, not an independently authenticated trust anchor. No P2 promotion.

Next U36: inspect native identity allocation and implement installation-wide root/node/arena/descriptor identity ownership and non-overlapping reservation, preserving append-only atomic publication and existing immutable evidence semantics. Require independent multi-root, multi-process and recovery tests before any promotion.
