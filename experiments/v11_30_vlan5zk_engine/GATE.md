# V11.30-VLAN.5zk — capacity and mixed component integration PASS; complete engine HOLD

Parent 0d22c723a139d77b6ecdb4374d043b58c7fccd9e. All 46 runtime source files unchanged, tree 97b57113751bae7564a592d05307c8d63bc8c9ba. No production changes. Main unchanged. No GitHub Actions.

## Executed locally
- 28/28 full production-sized capacity runs: GCC/Clang optimized, UBSan, ASan/UBSan, GCC TSan, at 1/2/4/8 workers. 68,812,800 admitted history calls (excluding intentional saturation/recycling probes); 99,724,800 bucket/window checks; no unexpected misses. Balanced set construction fills every host/service slot, 640 seconds per run. At 8 workers 4096 host and 8192 service slots, 5,242,880 calls; GCC native RSS 515200 KiB, Clang native 515328 KiB. Deliberate capacity misses, continued existing-key use, expired recycling checked. Synthetic balanced workload, not a random-key capacity guarantee.
- 168/168 mixed component harness runs in same seven compiler configurations; 1/2/4/8 workers, classic PCAP/native PCAPNG/mixed, shared and isolated namespaces. 3,087,000 repeated synthetic frame instances, 882,000 full-flow admissions, 7,980 exact window checks. Native checked PCAPNG parser, strict decoder, admission binding, slot lease and history source are exact pinned bytes. Classic reader and sequential visits to both tracks are test-only, not production sorting or concurrency of both analysis tracks. All four admission classes, QinQ, truncation, priority-tag HOLD, fragment HOLD and malformed input. 16 generated fixture files SHA-256 unchanged. No traffic transmitted.
- Four executed extracted 5zj post-join gate tests (GCC/Clang native and ASan/UBSan) reject track disagreement, equal-wrong track totals, local and aggregate overflow, equal-wrong history bytes and count mismatch.
- Test sources and fixture generator attached to this commit match the local executed bytes; full log matrix, runners and multi-archive stitch utility are in the local qualification ZIP.
- 17/46 runtime files verified byte-for-byte locally; 29 missing, including ndr_live_pools.c. Direct Git/DNS and archive retrieval failed; prior Library archives listed but authorized raw-byte materialization unavailable; earlier cloud credits exhausted. Full-engine compiler matrix, historical regression, real PCAP datasets, concurrent sorting, forensic persistence and live capture remain HOLD. No new runtime patch or promotion.

## Reproduce selected native checks
From this directory, verify CANDIDATE_BLOBS against src, then compile locally:
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread saturation.c -lm -o /tmp/5zk-sat
/tmp/5zk-sat 8
python3 fixtures.py
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread mixed.c -lm -o /tmp/5zk-mixed
/tmp/5zk-mixed 0 fixtures/0.pcap fixtures/1.pcapng
/tmp/5zk-mixed 1 fixtures/0.pcap fixtures/1.pcapng
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic track_gate.c -lm -o /tmp/5zk-track
/tmp/5zk-track
