# V11.31I40U.6 — Continuous native component pipeline qualification

Baseline 8ea57143666379e2ed58e7d2845fe86e14839029. All 23 pinned source/fixture Git blob identities checked before and after each matrix. No original runtime modifications. Actual native decoder, binding, packet/frame arenas, slab directory, generation leases, sort-key selection and IOC worker exercised in a continuous harness: one ingress thread plus independent sorting and analysis threads per track/shard, 5 or 17 threads total. One reusable batch cell per lane, atomic bitmap membership, no application mutex or FIFO. Initial consumer start waits for first frame pool saturation; after that, group-of-ten publication watermarks never wait for drain. Synthetic timestamps and shard mapping are harness controlled; production ingress/time-wheel scheduler is not executed.

12/12 runs passed (GCC/Clang scalar and SIMD, Clang ASan+UBSan, GCC TSan, each with 1 and 4 shards). Per run: 20,000 packets, 1,078,000 wire bytes, 40,000 analysis visits, 20,000 retirements. IOC per run [skip,miss,candidate,hold] = [2000,6000,8000,4000]. Aggregate 240,000 packet records, 12,936,000 wire bytes, 480,000 analysis visits, 240,000 retirements. 598,814 offline frame allocation retries (scheduling dependent), 63,741 sort batches, 239,218 publications after first retirement and before final publication. All runs reached 64/64 frame occupancy, drained every frame and packet slot, rejected stale leases, preserved exact captured bytes, and observed strictly increasing (event_ns,sequence) per track/shard with matching track order checksums. Per-packet visit matrix proves exact-once accounting for these fixtures. No unexpected drops, duplicate visits or sanitizer diagnostics. 1024 packet slots; zero slot allocation retries, so slot exhaustion is not qualified. Offline allocation retry is not physical-NIC loss behavior. Repeated ten-frame synthetic fixture; no throughput or real malware accuracy claim. Accounting-only completion gate passes; intentionally malformed packets trigger explicit IP rejection gate. No full-engine COMPLETE claim.

Local evidence package: V11.31I40U.6-continuous-native-pipeline.zip
SHA256: 945e6dcddd548c34167e09a15508e15318d8d5d128e181bccd37a3b11eec4a06
Harness Git blob: 3b81e44d974af0eac16d91418974546ac0ec5cef
Runner Git blob: 09ef36684667a1d7b107f6aca878af1699795781
Primary matrix JSON SHA256: 6b65199169e1694758532c34a56f50994f0353615632713e8a7b448511a30ec5
TSan matrix JSON SHA256: 511102f0415bc120fafb5d305f359edcfe194d437659c63df1e799e2e089ecc9
Journal SHA256 (identical across all runs): 81b81d6d5c0f45a11fef5a2c6424a1453841bdf1f4cba153621cf0bd443eb0dc

Harness, runner, source snapshots and logs are in the local archive, not in this commit. Full native source archive remains unavailable locally (Git DNS failure). Full engine compilation/execution, actual production scheduler, native HyperROOT, forensic and independent real PCAP qualification remain HOLD. No live capture, production authority, mitigation or persistent retention activation. P0/P1 HOLD; P2 DENIED.

Checkpoint: CONTINUOUS_NATIVE_COMPONENT_PASS_FULL_ENGINE_HOLD.
