# V11.31I40U.10 — certified offline source frontiers and pressure admission

Pinned baseline dc2fc8202387297039500eee7ebcfaed463129d3. U.9 ZIP SHA-256 verified. New C11 candidate headers and their unit tests are published here, not activated in production. Git blobs independently match locally executed sources.

24/24 functional runs passed, GCC/Clang optimized, Clang ASan+UBSan and GCC TSan, zero stderr bytes: 4 watermark units, 4 classic-PCAP preflight units, 16 four-source synthetic replay runs (1/4 shards, dense/sparse event times). 320,000 normal records, 128 separate late HOLD records (7552 held wire bytes), 640,000 analysis visits, 17,248,000 normal wire bytes, 320,000 retirements. IOC [skip,miss,candidate,hold] = [32000,96000,128000,64000] for normal pipeline. All runs reached 64/64 frame blocks; 89,302 offline frame retries, 0 slot retries, 139,742 sort batches. Early pressure eligible visits 193599/186014 (track 0/1). No loss, duplicate, ordering inversion or leaks in harness. Synthetic source indexes and repeated ten-frame fixture, not production ingest or sort_worker. Separate preflight tests original fixture and 4 generated classic PCAP byte-order/resolution variants: source ordinal, offset, bounded reordering, late flags, capacity/truncation refusal.

Complete immutable ordered metadata index, atomic per-source cursors, min unpublished rank, separate EOF, timestamp/rank verification, equal-time tie source+ordinal, independent 10/15 second cutoffs. Pressure releases only certified earlier ranks. One producer at a time owns rank admission; parsing and analysis can run in parallel. No advance on failed reservation/publication. No packet bytes in index. Classic-PCAP preflight scans metadata, requires caller-owned bounded buffers and immutable source throughout replay. Conservative HOLD if either track's source-local lateness limit violated; retain reference and track mask, no normal IOC or mitigation/retention authority.

Two optimized read-only microbenchmarks (not allocator throughput): GCC median ns/lookup dispersed single-free-bit scalar flat 1368.85, SSE2 flat 1297.06, scalar hierarchy 2.66; Clang 1024.37, 949.09, 2.50. First-word cases GCC 1.64/2.18/2.45 and Clang 2.46/3.00/2.46. No SIMD modification to U.9.

Local evidence ZIP V11.31I40U.10-offline-watermark-qualification.zip
SHA256 7172614b1ce60c297263d931feb8d9e0b0c01a92f9e2e95a88454acfc7f2993b
Watermark header 51a839bb28b621e1f266271ce06813a8c23d1491
Preflight header 3fa1e078d9c4cb0670338783aca5fd09abebd42c
Watermark unit 3be55446b7dd8edc8f104255370a988d544ec68a
Preflight unit ea26e4dd7ce3b99c4d5acd629b54cb2bed3a09e1
Integration harness fa3f4e68d3194a71f2718b139c1b4ef29130d339
Index benchmark 2c811e627ef2f06a5f473f77e485a4048de1ab9c
Full harnesses, pinned dependencies, run scripts and logs in archive. Run bash tests/run.sh, bash tests/run_preflight.sh, bash tests/run_bench.sh (x86-64).

Limitations: full source clone blocked by Git DNS. Cold index requires O(N) metadata (40-byte entry + 8-byte rank per admitted record on tested ABI, excludes scratch/held entries); scalable external offset merge outstanding. Rank is separate from original forensic identity; harness substitutes PacketRecord.sequence only for ordering. Strict rank admission logically serializes slot publication; measure cost. Offline pressure relaxation requires certified complete index, never live unknown-future traffic. Actual preflight not yet coupled to multi-source replay. PCAPNG, source mutation between preflight/replay, worker failure/cancellation, simultaneous packet-slot exhaustion in this integration, actual production scheduler and complete native executable remain HOLD. No real malware accuracy, production authority, live capture, mitigation or persistent retention activation. P0/P1 HOLD; P2 DENIED.

Checkpoint CERTIFIED_OFFLINE_FRONTIER_COMPONENT_PASS_FULL_ENGINE_HOLD.
