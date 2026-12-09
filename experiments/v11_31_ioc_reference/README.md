# HF-X NDR V11.31I40G — Density-adaptive IOC page forest

Checkpoint: `I40G_ADAPTIVE_REFERENCE_PASS_PERFORMANCE_NATIVE_HOLD`.

## Scope
This standalone C11 reference advances I40F. The inherited I40D journal format (HFXI40D1 boot, I40D frames, PREPARE/COMMIT/ABORT and terminal checksum) is unchanged. The actual HyperROOT persistent IOC ABI and integrated NDR engine remain unqualified. No network feed retrieval or malware execution in this stage. No GitHub Actions or Git repository changes.

## Architecture
- All seven typed roots and eight source slots retain independent logical trees. IP and endpoint roots retain the I40F low-24-bit suffix selector, NOT CIDR matching. IPv4 and IPv6 still share the per-source directory; the family and port are checked exactly. Independent family-specific layouts and distinct port routing are deferred.
- Four adaptive page classes: 4 slots/64 bytes, 16/160 bytes, 64/560 bytes, 256/2064 bytes. Includes 16-byte header. Small pages contain 16 selector bytes for SSE2 exact comparison (scalar fallback); bitmap pages use 256-bit occupancy plus rank; dense pages use direct byte indexing. Four stable slab pools, 64 pages per slab, maximum 65,536 slabs per class. Slab memory is malloc-backed, retained until close, not necessarily cache-line aligned for each page. `-DHR_SCALAR` disables explicit SSE2; no independent SIMD speed advantage established.
- A page entry is zero (absent), odd `(journal_offset<<1)|1`, or even `(page_id<<1)`. A nonzero 32-bit page ID encodes class in its high two bits and one-based slab-relative ordinal in the lower 30 bits. No RAM pointer-based collision nodes remain. Slab base pointers and publication-root pointers are still RAM pointers. Page IDs are reconstructed on journal recovery, not persistent native node IDs.
- Shared selectors use additional distinguishing key bytes. Virtual key encodes length (two bytes) then canonical bytes. The selected bytes need not be visited in fixed order; a path never needs to select the same byte twice. Full-key validation is mandatory even if earlier bytes are skipped. Lookup bounded by canonical key length, not a proof of one-access O(1) value lookup. All indicators still preserve per-source revision, interval, and evidence digest.
- Promotion is monotonic (4 -> 16 -> 64 -> 256). Tombstones preserve revision history, so pages do not shrink after revocation. No physical deletion of historical observations, no automatic arena segment rollover, and fixed capacities remain. These limits are deliberate reference scope decisions.
- Single writer copies only shared paths, promotes unpublished pages, and syncs journal before atomic publication. Reader hazards protect all reachable pages; readers allocate no memory, take no mutexes, and perform no disk I/O. C11 SC ordering remains unchanged. 64 reader slots. Retry limit 16, -1 means invalid/retry, not a miss. Close requires external quiescence. No cross-process writer exclusion. Writer-only page diagnostics `hr_page_stats` and `hr_page_classes` report high-water IDs, reusable IDs, and actual reserved page-slab bytes (not total RSS).
- Journal checksum is for accidental corruption, not cryptographic integrity/authentication. Source feed projection retains I40C provenance; no raw provider response was fetched this stage. Native forensic evidence roots are not repurposed for live authority. A hit is an IOC candidate, not confirmed malicious traffic.

## Reproduction
From archive root:

```
sh tests/run.sh
sh tests/run.sh --concurrent
sh tests/run.sh --bench
sh tests/compare.sh /absolute/path/to/V11.31I40D /absolute/path/to/V11.31I40F
```

Compare requires previous D/F packages. Same GCC flags and same workload sources for all compared stages; all use public hr_lookup. Timings include key generation, slot registration where applicable, loop/result validation; single runs on virtualized unpinned host, no percentile or packet-throughput measurement. F was not tested at 10M scattered or concentrated in this stage. All datasets use synthetic documentation-prefix IPv6 addresses. Distribution mode 0=scattered, 1=shared-selector in distribution.c; concurrent.c uses 0=sequential,1=scattered,2=shared-selector. See raw evidence logs, not past-stage logs. TSAN:

```
gcc -std=c11 -O1 -g -fsanitize=thread -fno-pie -no-pie -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c tests/test.c -pthread -o /tmp/i40g-tsan
(cd /tmp && ./i40g-tsan)
```

## Results
- Inherited correctness tests, promotion-boundary test (including aborted promotions), dense 256-child occupancy, variable-length keys, scalar vs explicit SIMD oracle, recovery, five historical source projections, 203 truncation and 202 mutation cases PASS. Clang ASan/UBSan functional, radix, direct and adaptive tests PASS; GCC TSAN basic functional regression exit 0. No formal proof or large-corpus TSAN qualification.
- At 1M scattered IOCs, F peak RSS 223744 KiB vs G 104576 KiB (-53.3%); at 100K, 118400 vs 12544 KiB (-89.4%). 1M shared selector hit latency F 1656.2 vs G 589.9 ns (2.81x improvement), D 389.7 ns. Sequential G is slower than F in this campaign. At 10M sequential D/F/G hit latency 454.7/272.0/310.1 ns, miss 180.2/11.5/16.2 ns, peak RSS 1053696/875008/872448 KiB. At 10M scattered and concentrated, G slower than D (595.6 vs 526.0 and 795.8 vs 611.8 ns) and uses more RAM than D (1099776 and 1099904 KiB vs 1053696). This remains a performance HOLD. Synthetic correctness across every tested size/distribution, 200k hits and 200k misses per workload.
- G incremental durable updates (100 per size) 231.4/302.8/261.0 us at 100K/1M/10M; sequential only. Concurrent experiments at 1M per distribution, 4 readers, 1000 two-source commits each: 5,910,077 + 5,917,650 + 3,485,267 = 15,312,994 completed reader lookups, no mixed results or retry-limit returns. Active pages 3927/94826/94352 unchanged; high-water increased by 14/17/18 respectively. All 64 updated keys checked after each recovery.

## Blockers / next stage
Native HyperROOT ABI and direct native file-offset node identity, independent IP family/endpoint roots, distribution-independent superiority over I40D, 10M concurrent stress and physical power-loss remain HOLD. No signed provider authentication or authenticated live feeds, no NDR runtime packet processing. Index pages rebuilt in RAM on journal replay, not directly read as persistent native slabs. Next stage I40H: benchmark cache-efficient compressed secondary addressing and batch lookup with explicit reader-slot reuse; compare page-density/branch-order variants, latency distributions and RSS before selecting the production path.
