# V11.31I40U.5 — Native component pipeline qualification

Baseline 831620f149aecc9e3854a29be0e712ba432b97c1. Ten additional native headers recovered; 23 pinned input paths verified before/after each matrix. No runtime source changes.

Executed the actual native strict decoder, binding, verdict, packet arena, frame pool, slab directory, generation leases, sort-key selection, and IOC worker together in a wave-based harness. One staged producer, manually populated native sort-arena bitmap membership, synthetic event order, concurrent track/shard consumers. This is not the production ingress/time-wheel scheduler or native main executable. The original ten-frame synthetic PCAP is repeated; original bytes and capture times preserved. No live capture, production authority, mitigation or persistent retention activation.

Five primary GCC/Clang configurations (scalar/SIMD plus Clang ASan+UBSan), 1 and 4 shards each, plus separate GCC TSan for both shard counts. 12/12 runs passed, zero sanitizer diagnostics. Per run: 100 waves of 100 records; 10,000 packets, 539,000 wire bytes, 20,000 track visits, 10,000 retirements. IOC counts [skip,miss,candidate,hold] = [1000,3000,4000,2000]. Admission counts [non-IP,policy-hold,endpoint-only,full-flow] = [1000,2000,0,7000]. Exact byte/order/identity/retirement conservation. One deliberate frame-pool saturation refusal per run, checked constant-time full rejection, recovery, stale token denial. Twelve runs total 120,000 packet records, 6,468,000 wire bytes, 240,000 track visits, 120,000 retirements. No unexpected drops. Journal identical across all runs. Gate tests cover accounting and injected rejection/count/byte failures; no full-engine COMPLETE claim.

Local evidence package: V11.31I40U.5-native-component-pipeline.zip
SHA256: b1f4378c287c8d53cf5cafec6dca81e0c2156bc7d9db5250c71dac3296a423e9
Harness Git blob identity: 7e9a5f978daab90b577a17a9d016a0dd093a403c
Runner Git blob identity: 9b3bcf585c55005976df7c780c17929e117baa34
Primary matrix JSON SHA256: 555b3cacd7ebc29111513d2c24e914637adc86b911c2f4d54c05302798cc11a3
TSan matrix JSON SHA256: 0bf464897041df465ec41537cfdbbfbc7a1a800e87c129f05c9f4e94894aef2d
Journal SHA256: 81b81d6d5c0f45a11fef5a2c6424a1453841bdf1f4cba153621cf0bd443eb0dc

Harness, runner, source snapshots and logs are in the local archive, not in this commit. Full native source archive remains unavailable locally (Git DNS and raw binary transfer failure). No full-engine compilation, real PCAP accuracy, native HyperROOT, forensic or live qualification. P0/P1 HOLD; P2 DENIED.

Checkpoint: NATIVE_COMPONENT_PIPELINE_PASS_FULL_ENGINE_HOLD.
