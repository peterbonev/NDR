# V11.31I40U.4 — concurrent publication and native offline worker qualification

Baseline: f819c0296aa94f08c08107ec79801c859a5ffafe. Scope: standalone reference publication with real native PacketRecord and NrScreen headers, not the integrated native engine. Seven input source blobs verified before/after. No original runtime source changes, no CI execution.

| Configuration | Successful packet evaluations | Batches | Commits | Aborts | Worker records |
|---|---:|---:|---:|---:|---:|
| GCC SIMD | 1158880 | 72430 | 103 | 25 | 8024 |
| GCC scalar | 1249408 | 78088 | 103 | 25 | 8024 |
| Clang SIMD | 1213504 | 75844 | 103 | 25 | 8024 |
| Clang scalar | 1574912 | 98432 | 103 | 25 | 8024 |
| Clang ASan+UBSan | 396112 | 24757 | 103 | 25 | 8024 |
| Total (primary matrix) | 5592816 | 349551 | 515 | 125 | 40120 |

All eight concurrent readers independently observed every committed generation; 4120 observations, no aborted generations, no assertion failures, no observed pin failures. One consistent generation across each batch; journal bytes identical across configurations. Separate GCC ThreadSanitizer publication and worker tests both exited zero, with no diagnostics (144640 evaluations and 8024 records respectively, excluded from primary matrix). Stress counts are scheduling-dependent, not throughput benchmarks or formal race-freedom proof. No forced pin-failure coverage.

Worker adapter test uses synthetic metadata, not actual decoder or pool scheduler. Eight workers, 1003 records each, expected classifications per configuration: candidate 2008, miss 3008, hold 2000, skip 1008. All 64 reader slots exercised, including exhaustion and reuse. Immutable metadata, partial-batch shutdown flush, wrong-generation refusal, counter saturation tested.

Local evidence package: V11.31I40U.4-concurrent-worker-qualification.zip
SHA256: 0f2aea134c01b24e60cd3c0e12a369ba31300ecf1bf417046878da2a76a7083b
Machine report SHA256: 65e4b5ac083c652edd67be827769a60812cd2959c33e046421931e896f3b1f0d
Both C harness Git blob identities match locally executed tests:
- concurrent: 42a939b86306f38a40db6a59bd8af2626cd47ba5
- worker: 8c354538921480a496856678f067dfba6f2a88d1

From repository root, use fresh journal paths; never define NDEBUG:

```sh
REF=experiments/v11_31_ioc_reference
NATIVE=experiments/v11_30_vlan5zs_engine/src
for t in concurrent worker; do
  cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$REF/include" -I"$NATIVE" -I"$NATIVE/decoder" "$REF/src/ioc_root.c" "$REF/src/ndr_ioc.c" "$REF/tests/i40u4_$t.c" -pthread -o "/tmp/i40u4-$t"
  timeout 60 "/tmp/i40u4-$t" "/tmp/i40u4-new-$t.bin"
done
```

Local test runner and logs are in evidence ZIP, not the commit. Full native source archive unavailable locally (Git DNS and raw download failure). Full-engine compile/run, decoder/pool/shard/retirement integration, native HyperROOT, forensic and real PCAP qualification remain HOLD. No authority, live capture, mitigation or retention activation. P0/P1 HOLD; P2 DENIED.

Checkpoint: NATIVE_WORKER_COMPONENT_PASS_FULL_ENGINE_HOLD.
