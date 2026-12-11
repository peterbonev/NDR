# V11.31I40U.7 — Production scheduler function qualification

Pinned baseline 7c8f3491c8bb66661a8946ec7dee74a23ef58831, native main blob c468bfb74387ce56e2b83a0572b4b9fe2bd390f6. Seven exact production functions (lines 208–291 and 357–463) extracted from the native main, independently verified remote/local Git blob 99129293b29148a206a464174d157b7d6f1cd285. Harness supplies minimal Engine, synthetic clock and records, and drives actual selection, publication, rollover and retirement functions. reserve_slot copied separately. Full production sort_worker/analyze_worker, actual ingress, decoder and IOC screening not executed in U.7. Staged saturation/drain cycles with concurrent track/shard consumers; not simultaneous production ingress and drain.

GCC 14.2 and Clang 17 optimized, Clang ASan+UBSan and GCC TSan, each with 1 and 4 shards: 8/8 pass, no stderr diagnostics. Per run: 12288 regular records, 1 intentionally late record and 1 capture-clock fallback record; 24580 track visits; 12 simultaneous saturations of 1024 packet slots and frame blocks. Total: 98320 records, 196640 visits, 96 simultaneous saturation/recovery cycles, 220 wheel reuses, 49160 receive-clock fallback publications, 16 deliberate late regressions (one per track per run). No losses, duplicates, unreleased frame blocks, unrecycled slots or residual wheel/fallback membership. Exact 10 and 15 second cutoff boundaries tested. Late regressions measured by harness, not full-engine JSON report. Production reserve_slot exhaustion scans up to capacity, not O(1). Synthetic metadata/frames only, no performance claim. Strict compiler warnings except unused static functions in extracted header harness.

Defects: default windows 10/15 seconds, but --reorder-ms 10000 yields 10000/10005 ms and v+5 can wrap before conversion. account() detects timestamp regressions but not equal-time sequence inversions; completion_failures lacks an explicit ordering-regression bit. Candidate patch changes secondary window to primary +5000 ms, widens arithmetic, counts timestamp and equal-time sequence regressions, and adds completion bit 14. Proposed patch is NOT applied to runtime. Isolated expressions passed GCC and Clang; full rebuild, caller compatibility review (particularly small custom windows), pinned smoke test update for changed native blob and actual late-input replay remain mandatory. Apply only on pinned baseline, git apply --unidiff-zero --check first. Historical recovery and U.6 baseline unchanged.

Local evidence ZIP V11.31I40U.7-wheel-pressure-qualification.zip
SHA256 8650e48af563a44fdf5c55a9492cfce8b6e4659082c23f23771677d9eb2908aa
Harness blob 61950fdc08e531aad2bae5c2eb57510ff4e38891
Window test blob ed4e3b5c2b83f3b088b0d0f89b956a750c1951fd
Candidate patch blob 212a145c446d6ed18ffb9ae755a0b0db755ebf71
Full harness, source snapshots, runner and test logs in local ZIP.

Checkpoint PRODUCTION_WHEEL_FUNCTIONS_PASS_ORDER_GATE_PATCH_PENDING_FULL_ENGINE_HOLD. Full source archive remains unavailable locally (Git DNS blocked). P0/P1 HOLD, P2 DENIED. No live capture, production authority, mitigation or persistent retention activation.
