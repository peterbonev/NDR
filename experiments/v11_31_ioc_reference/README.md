# V11.31I40H — cache-efficient multidimensional IOC addressing

Checkpoint: I40H_BATCH_REFERENCE_PASS_NATIVE_SINGLE_HOLD.

## Implementation
Based on the supplied I40G archive. Seven wire IOC categories, nine internal lanes (0 IPv4, 1 IPv4 endpoint, 2 domain, 3 URL, 4 SHA256, 5 SHA1, 6 MD5, 7 IPv6, 8 IPv6 endpoint). Separate source masks and directories for each lane. IP selectors use final three address bytes, endpoint selectors use final address byte plus two port bytes. The on-disk I40D1 boot/transaction/observation format is unchanged. Single writer, C11 atomics, immutable adaptive pages, slab-relative IDs, hazard pointer reclamation and disk sync before publication are retained. The append-only journal retains tombstones and historical observations.

`hr_lookup_batch` pins one root for 1..64 independent input queries, processes waves of eight interleaved traversals with software prefetch, and returns a per-item result and generation. Valid results share the same generation. Invalid inputs return -1; pin failure returns 0 for the batch, not a miss. Input/output must not alias, key storage must remain valid, and each registered reader slot is exclusively owned by one caller. Existing per-page SSE2 and key comparisons remain; no AVX gather or true cross-query SIMD is claimed. No new threads, locks or allocation in lookup. Writer serializes feed transactions. The native HyperROOT ABI and NDR integration remain unimplemented.

## Reproduction
From this directory: `sh tests/run.sh` runs inherited and new functional tests, scalar builds, Feodo fixture migration, ASan/UBSan when clang is present. `sh tests/compare_batch.sh /absolute/path/I40D /absolute/path/I40G 1000000` runs the new same-host comparison. Mode 0 sequential, 1 scattered, 2 shared selector. Synthetic IPv6 documentation prefix only. `tests/compare.sh` is inherited and retained for historical reproduction; it labels its current build G, not H, so use compare_batch.sh for this stage. To reproduce 10M concurrency in an isolated working directory:

```
cc -std=c11 -O3 -march=native -Wall -Wextra -Werror -pedantic -DN=10000000u -Iinclude src/ioc_root.c tests/concurrent.c -pthread -o /tmp/i40h-concurrent
(cd /tmp && ./i40h-concurrent 0)
```

ThreadSanitizer: `cc -std=c11 -O1 -g -fsanitize=thread -Iinclude src/ioc_root.c tests/batch.c -pthread -o /tmp/i40h-tsan`; run in an isolated directory. No GitHub Actions used.

## Measured results
Mean successful lookup nanoseconds per item, D single vs H 64-query wave8 batch:

| N | Sequential D/H | Scattered D/H | Concentrated D/H |
|---|---:|---:|---:|
| 100K | 102.6 / 84.0 | 90.2 / 78.3 | 119.5 / 81.1 |
| 1M | 250.4 / 127.6 | 293.9 / 160.6 | 232.9 / 172.9 |
| 10M | 377.7 / 186.1 | 1448.4 / 201.7 | 677.7 / 223.1 |

Each method checks 262,144 hits and 262,144 misses. Keys are generated outside the measured interval; query setup for the batch also outside the interval. Each elapsed group of 64 results is divided by 64: p50/p95/p99 are percentiles of group-average cost, not per-packet latency. D has no registered-reader API. G and H single use a registered slot; H batch pins once. Runs are not randomized or statistically replicated; H single runs before H batch and may warm caches. The 10M scattered D result is particularly noisy. Combined 10M run timed out during concentrated D build; D and H concentrated cases completed in separate invocations. 100K concentrated negative lookup regresses (D 61.7, H batch 66.4 ns); H single concentrated 10M is 972.2 ns. No cache hardware counters measured. No distribution-independent production performance certification. No fresh 10M G comparison.

10M sequential baseline plus 128 source observations: 1,000 two-source updates; 15,927,936 concurrent item lookups, no mixed-generation results or retry-limit returns. Active pages 39,220 both before and after; 21 additional reusable pages. Recovery verified all 64 updated keys. Mixed-type batch tests across all sizes 1..64 pass, including invalid, expiry, misses, per-item offsets, generation consistency, scalar fallback, ASan/UBSan and TSan. Concurrent 10M scattered and concentrated, physical power loss, native integration, arena rollover and performance with real mixed feeds remain HOLD.

Raw logs are in evidence/. I40G-inherited contains historical logs, not current validation. Feodo fixtures inherited from I40C. Archive SHA256SUMS covers package contents. No repository push made. Decisions: wave width 8, batch limit 64, port-aware selectors, prefetch distance one traversal round; these are provisional and not auto-tuned.
