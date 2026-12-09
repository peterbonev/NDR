# HF-X NDR V11.31I40F — Direct-addressed IOC forest reference

Checkpoint: `I40F_DIRECT_REFERENCE_PASS_DISTRIBUTION_NATIVE_HOLD`.

## Scope and compatibility
Derived from verified I40E archive. Retains the I40D/I40E journal format (HFXI40D1 boot, I40D frames, source-key-revision observations, PREPARE/COMMIT/ABORT and terminal checksum). The actual HyperROOT general persistent IOC forest integration and NDR runtime integration are **not implemented**. This standalone reference uses POSIX file operations, one writer, a fixed append-only observation arena in RAM and C11 atomic publication. No network feed retrieval or malware execution in this stage. No GitHub Actions or repository changes.

## Implementation
- Two IP roots (IP and IP+port) use a 24-bit direct selector from the low 24 address bits; separate directories per source. This is a suffix selector, NOT CIDR matching or a network-prefix tree. IPv4 and IPv6 full keys, family and endpoint ports are verified exactly. Other five roots retain I40E radix trees.
- Sparse three-level directory: 256 64-bit slots per page, 64-byte aligned, 64 pages per slab, maximum 16,384 slabs (1,048,576 page IDs). Page IDs map by arithmetic to stable slab and offset. Zero denotes missing. Leaf singleton encoded as `(observation_offset << 1) | 1`; shared selector uses an aligned radix pointer and exact key validation. Collision subtrees and top-level root pointers are still RAM pointers, not native HyperROOT addresses.
- Page reference counts and free list writer-private. Only exclusive pending pages are mutated. Shared paths are copied incrementally, unpublished pages can be recycled, old roots protected with C11 sequentially consistent hazards. No reader malloc, locks, disk I/O or packet mutation. No global quiescence required for opportunistic reclamation, except shutdown; caller must stop readers before closing. Reader registration exclusive per worker; retries bounded to 16, invalid/retry return -1 not a miss.
- Source presence mask avoids probing roots without observations. SSE2 compares full 16-byte chunks and uses scalar remainder; `-DHR_SCALAR` disables explicit SIMD. No independent SIMD speedup established. Slabs retained until close, page IDs reused only after hazard-protected reclamation. Persistent tombstones preserve revision history; no physical history deletion.
- New writer-only `hr_page_stats` reports high-water allocated IDs and reusable IDs. A fixed page limit or allocation failure aborts transaction. All existing one-writer, fixed-capacity assumptions remain. No cross-process writer exclusion implemented.

## Reproduction
From archive root:

```
sh tests/run.sh
sh tests/run.sh --concurrent
sh tests/run.sh --bench
sh tests/compare.sh /absolute/path/to/V11.31I40D /absolute/path/to/V11.31I40E
```

Comparison needs the previous D and E packages extracted. `common_bench.c` is the I40D workload reused against all three implementations with GCC -O3. All common workloads use the public `hr_lookup` interface, including per-call reader slot acquisition/release for E and F. Timings are mean latency including key generation, loop, and result validation; not network packet throughput. Single runs, not statistically controlled repeated samples. D/E/F tested sequentially on same environment. See evidence/environment.txt.

ThreadSanitizer reproduction (requires working GCC TSAN runtime):

```
gcc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=thread -fno-pie -no-pie -Iinclude src/ioc_root.c tests/test.c -pthread -o /tmp/i40f-tsan
(cd /tmp && ./i40f-tsan)
```

## Measured results
See evidence/benchmark.txt for same-host sequential IPv6 workloads at 100k, 1M, 10M. At 10M, D/E/F mean hit latency 300.5/3116.6/255.1 ns; miss 178.8/109.7/12.1 ns; F build 2.142s, recovery 1.467s, peak RSS 875008 KiB. F 100 incremental durable updates at 10M averaged 261.0 us in separate Fupdate run. Scalar F comparable (260.6 ns hit at 10M).

Distribution test: bijectively mixed IPv6 documentation-prefix keys. At 1M scattered keys F hit/miss 267.6/131.4 ns vs D 407.8/144.0 ns; F peak RSS 223744 KiB vs D 112384. At 1M shared-selector keys F hit/miss 2117.3/1846.3 ns vs D 413.9/149.5 ns. Both are correctness passes; distribution-independent performance and compact sparse page memory HOLD. At 100K scattered F uses 118400 KiB vs D 12544 KiB. Page sparsity and fallback tree traversal must be addressed before production adoption. Negative sequential workload uses neighboring absent addresses and is especially favorable to direct directory; no claim of arbitrary traffic throughput.

Concurrent 1M experiment: initial 1M unique IPv6 observations plus 128 inactive observations for 64 distinct keys/two sources. Four registered readers query stable positive, stable negative, or simultaneously toggled two-source keys. 1000 commits; 7,403,704 completed lookups, 0 mixed results, 0 bounded retry returns; active pages 3927 -> 3927, high water 3927 -> 3945, 18 reusable after quiescence. Recovery matches all 64 updated keys. See evidence/concurrent.txt. Large 10M concurrent replacement unqualified.

Tests: inherited seven types, expiration, abort, revision, 405 persistence fault cases, 16,384 radix oracle edits and 20,480 model checks, 5 historical Feodo evidence digests with zero active after replay; new direct oracle 16,384 edits, 18,432 checks on shared IPv4/IPv6 selectors, port collisions and sparse directories, repeated in scalar and ASAN/UBSAN modes. TSAN basic concurrent regression passed on executed run. No formal proof, physical power-loss, cryptographic journal authenticity or native ABI integration claim. No new threat feed credentials or data.

## Next
I40G: density-adaptive compact pages and secondary direct selectors for heavily shared address suffixes; retain exact-key and source validation. Require same-host distribution and multi-source tests at 100K/1M/10M, memory bounds, continued persistent compatibility and concurrent reader/reclamation tests. Integrate with native HyperROOT only against verified general forest ABI and independently qualify full NDR packet path. Existing evidence roots are historical only and cannot authorize live alarms.
