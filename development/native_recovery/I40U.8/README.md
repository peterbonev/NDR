# V11.31I40U.8 — atomic packet allocator candidate

Pinned baseline 8960952c9e039be978f03f4ef14cb057587bef47. Independently verified remote candidate header matches locally tested Git blob d205e200706e5ce4aad09f46a4d66c0ac1590b1d. Complete candidate main 78d2c5a6af63840a80ce988edd9e46e264b70e7e generated from exact pinned main c468bfb74387ce56e2b83a0572b4b9fe2bd390f6. Both are stored here as candidate files, not applied to runtime. Full main not compiled; Git DNS blocks complete source recovery.

32/32 executions passed with GCC, Clang, ASan+UBSan and TSan, all stderr empty. Allocator: 12 runs (1024, 16384, 65536 slots; 8 threads x 25000 operations each), 2,400,000 concurrent cycles split evenly between cancel and full lease lifecycle; 120,012 full-pool refusals without bitmap word visits; 12 injected max-generation permanent retirements. No scan retries observed. New header keeps slot layout and private bitmap in one offset-addressed arena. Bitmap overhead one bit/slot; control struct 96 bytes on tested host. Full rejection O(1) in capacity when credit is zero; successful allocation bounded by N/64 bitmap words, CAS retries are not wait-free. Cold audit reconciles lease phase, bit, free count and retired count.

Production wheel-function harness: 8 runs, 98,320 records, 196,640 visits, 96 simultaneous pool saturations, 220 wheel reuses, 49,160 fallback publications and 16 deliberately late regressions. Wheel excerpt differs from U.7 only by candidate retirement call. Staged saturation/drain, not production concurrent ingress. Continuous U.6-derived harness: 8 runs, 160,000 repeated-fixture records, 8,624,000 wire bytes, 320,000 visits, 160,000 retirements. IOC [skip,miss,candidate,hold] = [16000,48000,64000,32000], 739,344 frame allocation retries; no slot retries. Continuous harness uses bounded group watermark and independent track/shard threads, not production scheduler. Four isolated U.7 ordering/window regression runs passed. No real detection accuracy or live throughput claim.

Candidate main integration replaces reserve/retire sites, adds a cold pool audit to the completion gate, and stages the U.7 strict order/window fixes. Existing production caller increments dropped if reserve fails, including possible transient credit or scan failure; this must be evaluated before real runtime admission. Forced scan retry is not covered; full-capacity 2^22 allocation is not exercised. Compatibility of the new 5-second secondary-window separation must be validated. Full source transfer/build and actual late-input replay remain mandatory. No production source change or P2 activation.

Evidence package V11.31I40U.8-bitmap-allocator-qualification.zip
SHA256 7ba464eb7d145bde37d5ce85c59835525e9e00a5aeb64be220d0ca6d6108a182
Allocator harness Git blob cae3b295b2fd309b0745557058b6fb73cb3ed2a4
Wheel harness f12da8bc8a37928c335168573ace202963fc27e3
Modified wheel excerpt 4ecbad3a85db90690f20267c30b78f60ea1c9271
Continuous harness 173ac60f752aba4828f0673f4842f7d02d22ae11
Guarded integration script 603d14185fb73fbd9f68f32b00571a725b9cfa39
Full harnesses, pinned dependencies, run scripts and logs in the local ZIP. Do not copy candidate files into the live source tree until disposable checkout build and replay qualification.

Checkpoint BITMAP_ALLOCATOR_COMPONENT_PASS_FULL_ENGINE_HOLD. P0/P1 HOLD; P2 DENIED.
