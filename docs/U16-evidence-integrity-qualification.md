# V11.31I40U.16 — concurrent native replay and evidence integrity

Baseline dev ba88cfd24dbbbd8346a7df3be9e40cc1b403f782; main 9f2d31f1b3f97bb5454f0c7651b32fb03e46e0cd. U.14 and U.15 archives SHA256 verified; 18 native dependency blobs match dev. Direct clone still fails DNS.

Final 32/32 component tests (GCC 14.2, Clang 17, Clang ASan+UBSan, GCC TSan) passed: 16 complete mixed PCAP/PCAPNG synthetic replays, 12 controlled aborts, four integrity units. Empty final stderr. 320000 normal records, 17248000 wire bytes, 640000 dual-track visits, 320000 retirements. 128 late HOLD references separately checked, not screened as normal records. 157938 observations of publishing beyond next contiguous frontier. Ordinary window visits track0/1: 141121/131134; pressure:178174/188402; EOF:705/464. 160000 forensic packets, 480000 packet hashes and 8 cold startup calls; 160000 fast packets with zero provider calls. Both tracks verify byte identity relative to fixture in harness. Each completed run reached 64/64 frames. Up to four producers and eight combined sort/analyze lanes. Slot arena 1024, admission window 64, one frame per admitted rank; bounded rank window protects capacity for the missing head. No capture-sized in-memory index; positioned index reads per frontier snapshot, not an optimized hot path. No full production scheduler execution or independent separate sorter/analyzer threads.

Abort cases: missing head, cancel while a track owns a record, cancel while producers wait on full admission window and frame store rejects at physical exhaustion (four each). 608 published records retired, 565 by cold cleanup; 212 normal analysis visits (61/151) on discarded runs. No incomplete output authorized. 96 held references inspected in aborted runs but discarded. Physical packet arena not exhausted here. Unexpected thread crashes, cancellation while a thread blocks in actual I/O, and persistent publication remain unqualified. Fresh process per test. SHA-256 known vector, changed bytes, wrong length/mode, fast bypass checked in unit.

Initial TSan diagnostic inside OpenSSL 3.5.5 concurrent first-use path preserved in archive diagnostics/openssl-first-use-race.log. Cold forensic provider initialization before workers avoids that observed race; no suppressions. Not proof of OpenSSL race freedom. SHA-256 seals protect captured bytes relative to trusted digest, not source authenticity, metadata or persistent chain of custody. OpenSSL development headers/libcrypto needed for integrity tests. NDR fast mode bypasses provider calls, not a cryptographic claim. No forensic hashing of HOLD references yet.

Four complete reconstructed release make test executions passed: 4680 root transaction assertions, 2536128 concurrent IOC evaluations, 640 synthetic fixture comparisons and eight negative refusals, inherited suites and new evidence unit. No reported final sanitizer diagnostics. Counts scheduling dependent. No throughput benchmark. Production full engine, native HyperROOT, live capture and forensic persistent retention remain HOLD; P2 DENIED.

On either branch: make test-evidence-integrity (requires OpenSSL development headers/libcrypto). On dev, byte-verified native replay harness and generator are under tests/native. To reproduce a sparse forensic four-shard/four-producer run, from repository root:

```sh
tmp=$(mktemp -d)
cp tests/fixtures/mixed.pcap "$tmp/"
python3 tests/native/gen_mixed_capture.py "$tmp" 1
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude/index -Isrc/engine -Iinclude src/ioc/ioc_root.c src/ioc/ndr_ioc.c tests/native/concurrent_replay.c -pthread -lcrypto -o "$tmp/replay"
"$tmp/replay" "$tmp" "$tmp/test.journal" 4 0 1 0 4
rm -rf "$tmp"
```

Full qualification archive: V11.31I40U.16-concurrent-native-integrity-qualification.zip. SHA256 8d38574ff8f0d511cd96a239648c1f51fd948417ddbb30a4c08fe00b5077099f. Archive includes full pinned sources, final logs, initial diagnostic, fixture generator, runner (bash tests/run_u16.sh) and reconstructed release checkout. Checkpoint CONCURRENT_NATIVE_REPLAY_PASS_INTEGRITY_COMPONENT_PASS_FULL_ENGINE_HOLD.
