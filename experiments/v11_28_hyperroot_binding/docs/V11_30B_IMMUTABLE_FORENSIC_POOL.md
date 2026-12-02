# NDR V11.30B — immutable forensic raw-frame pool

Date: 2026-12-02. Parent NDR f8b7166739a511dbd5bc30d675b8c03f310dab26.
Status: FORENSIC_POOL_COMPONENT_PASS / ENGINE_INTEGRATION_HOLD / DURABLE_SINK_HOLD / LIVE_FORENSIC_HOLD.

## Contract
No mutation of original bytes in either mode. In ON, header-only analysis may not skip acquisition or preservation. Source timestamps, local UTC/monotonic timestamps, source/interface/section identifiers, link type, captured/wire/available lengths, sequence and mode epoch are separate metadata. Zero original timestamp is valid if present. No cryptographic authorization in operational detection. An evidence failure must not gate NDR detection. The earlier A startup guard remains in effect; ON is not yet a qualified operating mode.

## Component
src/ndr_forensic_pool.h provides a preallocated fixed-capacity array and a contiguous byte slab. Up to 65536 slots and 65536 bytes/slot, configurable bounded admission probe count. Actual capture-side admission performs at most that many probes; it never waits for a consumer, never allocates, performs no I/O or crypto, and returns false with sticky integrity accounting on exhaustion. Direct reference addressing O(1); discovery and allocation are bounded scans, not guaranteed O(1) total search. Saturation can be conservative even when a free slot exists beyond the probe limit. Memory allocation occurs at initialization; actual resident-memory pre-touch, huge-frame policy, and target-machine throughput qualification remain pending.

Packed atomic control: 59-bit monotonically increasing generation, writing bit and two independent 2-bit role states (pending, held, finishing, released). Exclusive producer copies bytes once and publishes with release; consumers acquire by generation-stamped reference, each role exactly once. FINISHING accounts for outcome before release; neither role can recycle storage while the other is held or pending. Exhausted generation is not wrapped. Original frames are not modified; subsequent generation may overwrite only after both roles finish. NDR and evidence consumers receive const byte pointers and separate copied metadata. API assumes trusted cooperating C callers, valid input buffer lengths, one holder per claimed role and no pointer use after finish. Const views do not provide hardware page protections or defend against arbitrary memory corruption. NDR role is one logical owner: integration must aggregate sorting/analysis and reassembly lifetime before release; existing per-track leases cannot be replaced without that audit.

Raw malformed/partial/truncated frames are retained when their available bytes fit; integrity flags remain sticky. Oversized or invalid admission and storage failure are counted. After sink failure, release is permitted only after sticky failure accounting (so detection need not wait for storage), and completeness is denied for the entire pool lifetime. This is intentionally conservative aggregate in-memory accounting, NOT durable per-source/per-mode-epoch loss evidence. Exact loss interval journal, kernel drop counters, persistent failure markers, recovery and sealing are still required. Quiescent complete() checks accepted counts, both completed roles, sticky failure flags and no outstanding state. A true result is pool-level conservation only; zero accepted frames is not certification of a capture interval. Durable acknowledgement is a trusted caller boolean in this component, simulated in tests; no actual file writes, fsync, signatures or HyperROOT operations. Pool destruction only after all users stop.

## Executed locally
GCC 14.2.0 strict C11 warnings as errors, native optimized, UBSan, ASan+UBSan, TSan (all four passed). In each mode: four producers/four consumers process 16000 synthetic frames, exactly once per role, exact 128-byte comparisons and metadata checks. Separate one-slot reuse stress test exercises 20000 consecutive generations with two concurrent readers, exact bytes and stale-generation denial. Across four modes: 144000 stress frames, 288000 verified role leases, 80000 single-slot generations; counts are repeated executions, not a real PCAP corpus or throughput benchmark. Producer buffers overwritten after publication to prove the stored copy is independent. Negative tests: invalid configuration, duplicate/stale claims and releases, saturation with evidence held, partial bytes, absent clock, failed sink, oversized input, external capture loss and generation exhaustion. Positive completion with simulated durable acknowledgements. ThreadSanitizer executed successfully, with no reported races; not a formal proof or universal lock-free performance claim. Waiting in stress harness only, never production producer API.

Reproduction from experiment directory:
```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread tests/forensic_pool_unit.c -o /tmp/fpool-native
/tmp/fpool-native
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all tests/forensic_pool_unit.c -o /tmp/fpool-ubsan
/tmp/fpool-ubsan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie tests/forensic_pool_unit.c -o /tmp/fpool-asan
/tmp/fpool-asan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=thread -no-pie tests/forensic_pool_unit.c -o /tmp/fpool-tsan
/tmp/fpool-tsan
```
Captured logs reports/v11_30b_pool.log and reports/v11_30b_tsan.log. Exact local source, test and log blob hashes verified on upload.

## Mandatory B.2
Implement the cold append-only raw-frame sink with a verified durable commit before role acknowledgement, exact frame and metadata codec, source/mode epoch/sequence failure accounting, recovery after torn writes, no original byte rewriting, immutable persistent references and bounded event-driven consumer discovery. Ensure a separate path for NDR on pool misses and failed persistence. Integrate at full-frame ingress before filtering or decoding, including malformed/non-IP frames; prove classic PCAP/PCAPNG and live truncation accounting. Live AF_PACKET qualification deferred to local machine. Existing live receive path cannot be labeled forensic-complete. Run actual engine dual-mode replay and storage fault tests. Do not lift A ON guard before readiness. Then C: runtime atomic mode switching with epoch cutoff/drain; D: separate operational and forensic HyperROOT roots; E: full integration.

This checkpoint introduces no engine source changes, no scheduler or interstage queue, no DB/mmap, no network transmission and no GitHub Actions. Earlier engine integration hold remains unresolved.
