# NDR V11.29O — full offline engine qualification completed (synthetic)

Status: FULL_ENGINE_BUILD_PASS / SYNTHETIC_OFFLINE_ENGINE_PASS / CAPTURE_FAULT_COMPONENT_PASS / REAL_CORPUS_AND_K_HANDOFF_HOLD.

Supersedes the source-transfer HOLD at d23f922fef5bd3f177f1c4983260adc1c3a101ee. User uploaded NDR-5162c80d1f29d9b0de93aef41d6c9e06613f2fdb.zip, SHA-256 4fa57c4220971d67c5d1e0f4ad1c3caaae33190f06aa5fe0af833e9736761c24. Extracted 2178 ZIP entries after path/symlink check. All 20 baseline compiler inputs matched the V11.29M manifest. Actual local GCC 14.2.0 builds: standard native, control native, control UBSan, control ASan+UBSan. All four passed. Actual N smoke runner: 32/32 passed, eight per binary, classic PCAP and PCAPNG, file and memory L7, HTTP and DNS, independent record and wire-byte conservation, no live proof in smoke. No GitHub Actions, live NIC or kernel replay.

## Regression
Initial baseline make -j4 test failed with two FileNotFoundError exceptions because build/ndr_live_pools_control was not a test prerequisite. After make integration_build, make -j4 test exited zero: 180/180 Python tests, including synthetic independent laboratory proof transport via local AF_UNIX IPC and durable signed root/journal validation, plus all invoked native and UBSan unit targets. TLS 12-test subtarget is included again in the 180 tests; not additive.

## Corrections
Before change, test-only GNU linker wrappers reproduced zero-byte fread/EIO at first PCAP record header with ferror true (exit 0 COMPLETE, 0 records, 0 capture_errors) and first packet realtime clock failure (exit 0 COMPLETE, 5 of 6 records, 0 capture_errors). Corrected classic PCAP fread EOF/error distinction, released scratch buffer on all subsequent error exits, reported clock_failures in JSON and included it in incomplete status and exit code. This addresses failed packet timestamp acquisition already counted by ingest, not every possible clock use in the engine. Added integration_build as a make test prerequisite. No changes to lock-free pool algorithms, wire protocol, proof admission or HyperROOT persistent formats. New O manifest pins changed engine source and Makefile, old M manifest retained unchanged for original N capsule.

After correction: four builds and 32/32 actual smoke cases again passed. First clean make test after the fix compiled all binaries and ran most tests before execution timeout; rerun of already-built make -j4 test completed with exit zero, 180/180 Python tests (6.210s reported by unittest), all unit prerequisites successful. Fault test executes actual engine with test-only wrapped fread/ferror/clock_gettime, three configurations, six cases each: clean nonempty and empty EOF, read failure, classic and PCAPNG clock failure, torn record. 18/18 PASS; nonzero exit and correct counters on error; no sanitizer diagnostics. Injected read error is simulated at stdio boundary, not a physical storage failure. Six modified/new source/build/test blobs matched locally tested Git hashes. Captured fault log matched local Git hash; smoke and regression results in this report summarize observed output.

Reproduce on this source checkout:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_v1129o.sh . /tmp/ndr-o-build
python3 tools/smoke_engine_v1129n.py --build /tmp/ndr-o-build --output /tmp/ndr-o-smoke
make -j4 test
python3 tools/test_capture_fault_v1129o.py
```
Use fresh output paths for smoke. Do not apply original M manifest to modified source.

## Remaining
No real PCAP/PCAPNG corpus found in uploaded archive. Actual engine synthetic signed proof-to-root/journal path passed via existing test, but complete engine-to-K-native-publisher integration has not been run; uploaded archive includes older V11.28 absorber and pinned K build handoff, not full K upstream source checkout. HyperROOT remains unchanged at 2507b7ebbb98e1fd4dadf7531364b0a0569af14e. Independently labeled real traffic, false positives/negatives, throughput, memory, full corpus gate, canonical forest approval and physical power loss remain HOLD. Physical NIC deferred. Next V11.29P: obtain original labeled PCAP corpus and pinned HyperROOT K source archive, execute actual closed-export-to-native publication and independently labeled offline qualification. Do not classify synthetic evidence as real attack truth.
