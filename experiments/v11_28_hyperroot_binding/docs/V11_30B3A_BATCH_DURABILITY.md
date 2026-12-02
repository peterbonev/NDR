# NDR V11.30B.3a — bounded cold consumer and batch durability

Date: 2026-12-02. Parent NDR 734e06b41ee5367b09b0cafdc4764b8bf562a02d.
Status: BATCH_POOL_SINK_COMPONENT_PASS / EVENT_DRIVEN_WORKER_HOLD / ENGINE_INGRESS_HOLD / SIGNED_SEAL_HOLD / FORENSIC_ON_HOLD.

## Implementation and invariants

No packet mutation, no dependency of NDR alarms on forensic persistence. The new header connects the exact existing generation-stamped pool (0fd580eda6b8fa7dfe53ab87aa357316f1ed8a76) and append-only journal (7df8748a450de771876482941b16e863bfea1d17). Existing sources and historical journal format unchanged. The batch context holds at most 64 leases, configurable at startup. Single cold consumer, bounded circular discovery scans, no FIFO or hot-path I/O. Both sinks must be fresh, regular and distinct inodes. Trusted caller supplies and binds unique segment identities to the same run; identity cross-binding not yet enforced by batch initializer. Same-filesystem secondary journal is only logically independent, not independent hardware.

The cold consumer claims evidence leases, stages the canonical frame records with the same hash-chain framing as B.2, and advances a shadow sink state. One fsync for the entire batch; committed sink counters and successful lease completion occur only after fsync returns success. On write or sync failure, poison the primary segment, deny all batch ACKs, preserve the original bytes on disk without truncation, and append per-frame uncertainty records to a distinct failure journal before releasing the corresponding evidence role. HFX_F_STORAGE records use unknown lost-byte count because readable records may already exist; the pool's inherited lost_bytes counter counts bytes lacking confirmed persistence, not necessarily physically absent disk bytes. If secondary logging also fails, increment the in-memory unlogged count and keep completeness denied. Continue NDR role completion independently; no new successful evidence ACKs from a poisoned writer. No primary restart/recovery or segment linking here. External cold loss notification accepts source/epoch/sequence-scoped loss records and sets sticky pool flags without double-counting bytes already counted by pool admission. This is not yet a nonblocking producer loss mailbox. Failed storage may cause forensic saturation; operational ingress must have an independent fallback path (not wired here).

Quiescent end checks all pool roles released, closes both journals with unsigned structural END if possible, and returns success only on positive frame count, no degradation, no unlogged losses, no finish errors, exact acknowledged-frame count and pool conservation. This is component completeness only, not a seal, complete capture claim or legal authority. Production caller must invoke drain on readiness or shutdown. No eventfd loop, full-frame capture integration, durable manifest or signed seal in this checkpoint.

## Executed locally
GCC 14.2.0. Strict C11 warnings as errors, native optimized, UBSan, ASan+UBSan and ThreadSanitizer all passed. Exact dependency headers reconstructed locally and verified against Git blob hashes. Full repository archive could not be downloaded because DNS resolution of codeload.github.com failed. No full engine build or replay. The first compilation detected misleading indentation in a test; corrected before execution.

Each of four test builds:
- 128 original frames recovered byte-identically and once per capture sequence, two real batch data fsyncs. Test-only linker wrapper verifies every evidence role still HELD and no durable ACK counter advance at sync entry. Prior per-record design requires 128 sync calls for 128 frames; new two calls measured; 98.4375% fewer data sync calls excluding segment create/end and failure records. No throughput benchmark.
- Actual concurrent cold writer thread stalls at a test barrier before fsync. Acquisition/NDR role proceeds through three frames, two evidence leases remain protected, all three bytes recovered after release.
- Injected EIO from fsync wrapper leaves two readable unacknowledged records and logs three uncertainty markers including a subsequent frame. Simultaneous secondary failure leaves three explicitly unlogged uncertainties, prevents completeness. NDR role completes in both scenarios.
- Partial source frame stored exactly; manually supplied pool miss loss record is durable, no double count, completeness denied.
- Actual RLIMIT_FSIZE partial-write fault in child: first staged record readable, second torn, no ACK for either, two secondary loss markers, read-only scanner recovers correct valid prefix. TSan log repeats the pre-fork stdout lines (buffered output), not additional executed cases. TSan exit zero and no reported races, not universal proof.

Reproduce from experiment directory:
```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread tests/forensic_batch_unit.c -Wl,--wrap=fsync -lcrypto -o /tmp/fb-native
/tmp/fb-native
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all tests/forensic_batch_unit.c -Wl,--wrap=fsync -lcrypto -o /tmp/fb-ubsan
/tmp/fb-ubsan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie tests/forensic_batch_unit.c -Wl,--wrap=fsync -lcrypto -o /tmp/fb-asan
/tmp/fb-asan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=thread -no-pie tests/forensic_batch_unit.c -Wl,--wrap=fsync -lcrypto -o /tmp/fb-tsan
/tmp/fb-tsan
```

All source/test/log bytes checked via local and repository Git blob hashes.

## Next mandatory gates
B.3b: event-driven cold consumer wakeup and quiescent drain; bounded lock-free loss admission independent of raw-frame capacity, per-source/epoch accounting and explicit overflow. Validate wakeup races, producer nonblocking behavior, and final durable conservation. B.3c: full-frame capture integration before decode/filtering; actual classic PCAP/PCAPNG replay, normal-mode fallback if evidence admission fails, all track lease lifetimes, engine equivalence and exact original frame metadata. C: mode epochs and runtime cutoff/drain. D: separate HyperROOT operational and forensic roots. Seal/authenticity and independent checkpoint, real physical NIC and high-rate storage throughput remain HOLD. Keep A forensic ON startup guard. No scheduler, database, mmap, FIFO or GitHub Actions introduced.
