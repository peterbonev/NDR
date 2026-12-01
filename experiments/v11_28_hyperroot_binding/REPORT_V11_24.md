# V11.24 — bounded flow pressure and accounting

Status: TARGETED_UNIT_PASS; integrated engine and real corpus HOLD.

Parent: 635813ee1e23b6198c73410ec85161e618790f42. The flow pool retains 8,192 entries per shard. The original primary bucket is retained; a distinct secondary bucket is derived deterministically. At most 16 slots are inspected. Existing matching keys are resolved before insertion. No active flow is evicted; expiration uses the resident protocol's 120s TCP, 60s UDP, 10s other timeout. Reuse retains monotonically increasing IDs and rejects ID exhaustion. Single writer per shard; no new lock, queue, scheduler or allocation in the packet path.

Local strict C11, UBSan and ASan+UBSan unit runs: PASS. Synthetic 8,192 unique TCP tuples using the production FNV key hash: one-bucket baseline 256 overflows, two-bucket primary-first 199 (22.27% reduction). Tests also cover bidirectional counters, late packets, exact idle boundary, secondary hits, full buckets, both directions of cross-protocol expiration, and ID exhaustion. First balancing prototype failed its original synthetic test and was discarded. This is not proof of universal improvement or real-corpus recovery. The table still has finite capacity.

The integrated wrapper adds lifetime flow-input and assigned packet/byte counters plus overflow bytes; flow_accounting status is independent of L7 reference status. This measures valid-IP calls to hfx_l7_flow, not all captured frames; existing flow_overflows counts failed packet assignments, not unique flows. The original capture/sort and TCP paths are retained. The wrapper and JSON changes are source-integrated but have not been built or executed locally because repository cloning is DNS-blocked and the corpus is unavailable. Historical reports and qualification scripts are inherited, not current validation.

Verified local unit source blobs: 42c32a7b2f7a33d3d948a14da9a38cb8a6b6179f and baaec5195aba337ffc2578ebc928bfd699860e21.

No GitHub Actions, live NIC, network replay, mitigation or new attack admissions. Next gate: build complete engine; verify flow counter conservation on every capture and compare real overflow/throughput; then advance UDP fragment processing. Physical NIC remains deferred.
