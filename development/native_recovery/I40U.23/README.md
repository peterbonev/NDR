# U.23 — exact non-hash replay index

Checkpoint RADIX_REPLAY_PASS_VARIABLE_SLAB_HOLD. Experimental only; no main promotion. Binary compressed radix tree (Patricia), keyed by 16-byte run UUID and 8-byte big-endian transaction number. At most 192 branch decisions and exact leaf comparison. One leaf per key, one branch per split, 2N-1 nodes. On tested ABI sizeof(ArNode)=48 (approximately 96 bytes per key at full capacity). Preallocated index pool, no runtime allocation on insertion, single writer, lock-free atomic 32-bit child publication and index-only concurrent readers. No reclamation until all readers quiesce. Disk backend remains exclusive owner; no concurrent disk lookup guarantee. No timing benchmark.

ai_build rebuilds disposable RAM index from committed U.22 slots, rejects repeated keys, skips abandoned slots. ai_publish replaces linear replay scan with radix search, direct slot lookup and exact byte comparison. New entries published in RAM after disk marker sync. U.22 file format remains unchanged. No general forest integration, physical power-loss qualification, cross-transaction content deduplication or global allocator yet. Variable-size descriptor/reference slab migration deferred deliberately to isolate index changes. Index allocation scales with configured slot limit, not occupied count. All inherited U.22 trust assumptions remain. No direct U.19 verification; synthetic FAST envelope tests are structural only.

Local GCC and Clang optimized strict C11, Clang ASan/UBSan, GCC TSan all passed: 10,000 distinct keys, four concurrent index readers, 19,999 radix nodes, capacity refusal, exact duplicate and ID conflict tests, 49 real persistent operation checks (16 creations, 16 replays after reopen, 16 byte conflicts, one full-capacity rejection) per run. No full repository regression. Direct clone DNS failed; source published through connector and all three source blob hashes match tested local files.

From this directory:
    gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread -I../I40U.22 -I../I40U.20 test_radix.c -o /tmp/u23 && /tmp/u23
    clang -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread -I../I40U.22 -I../I40U.20 test_radix.c -o /tmp/u23 && /tmp/u23
    clang -std=c11 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -I../I40U.22 -I../I40U.20 test_radix.c -o /tmp/u23 && /tmp/u23
    gcc -std=c11 -g -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=thread -I../I40U.22 -I../I40U.20 test_radix.c -o /tmp/u23 && /tmp/u23

Next U.24: fixed descriptor table with append-only variable-size reference slabs, durable publication order, recovery of orphan bytes and abandoned IDs, integrate radix index and qualify failure boundaries. P2 denied.
