# NDR V11.29M — independent source conservation

Status: SOURCE_CONSERVATION_COMPONENT_PASS / FULL_ENGINE_AND_CORPUS_HOLD.

Parent NDR 0579d83a8d22632c1f6766bb7ae7f27dda64b7fc. HyperROOT K authority unchanged at 2507b7ebbb98e1fd4dadf7531364b0a0569af14e.

## Scope
V11.29L compared two processing tracks to engine accepted counters. Those counters do not independently establish source packet conservation. M adds a bounded independent Python capture-container inventory, before and after the synchronous offline engine run, and compares original source record count, wire-byte totals, truncation counts, immediate counters, both tracks and PCAPNG section/opaque-block counts before invoking the publisher. Actual C source inspection confirms the engine immediate and track bytes are sums of wire_bytes. Source identity uses device/inode/size/mtime/ctime plus repeated inventory; this is not cryptographic content identity or protection against a hostile writer. Stable trusted paths remain a prerequisite. Captured-byte totals are inventoried but not compared to a nonexistent report field. Strict profile: PCAP 2.4 with supported link types, timestamped PCAPNG EPBs, supported interface and timestamp geometry; reject SPB and obsolete Packet Blocks, invalid snaplen, torn blocks. This profile may be stricter than the engine. Full source scanning twice is a cold-path qualification cost, not a live throughput measurement. Also check root boot geometry/CRC and journal boot CRC, record CRC/sequence before the zero-admitted-evidence branch; signature and full admission validation for nonempty exports remain delegated to K. Empty evidence is not a benign classification. No issuer or permit generation.

M entry point tools/run_offline_publication_v1129m.py enables the new gate; L entry point retains its original default behavior with an optional gate hook. The M gate must be used for source conservation. No changes to packet-path source, HyperROOT persistent formats, or proof authority.

## Executed locally
Linux x86_64, GCC 14.2.0, Python 3.13.5. Recovered exact actual src/ndr_pcapng_stream.h (blob 371166f7e5686a5d5b1f29a962ddb755e4d18562) from repository connector, verified git hash-object, and compiled the new C probe in strict native, UBSan, ASan+UBSan. All three native probes agree with independent Python inventory on mixed-endian, multi-interface synthetic PCAPNG and reject four malformed PCAPNG cases. Python inventory also passed four classic PCAP endian/resolution variants, nine malformed-container cases total, five report discrepancy cases, symlink rejection. No real attack packets or real labels used. Actual K shared library and CLI retained from L. M simulated-engine / actual-publisher boundary suite completed: 20/20 scenarios, L regression cases plus hidden packet loss, wire-byte mismatch, truncation mismatch, changed capture, corrupted empty root and journal boots. Negative cases preserve staging/native bytes and do not invoke publisher except the existing bad-signature backend negative. Three native synthetic records published, repeat run byte-stable. First combined test invocation exceeded 20-second tool timeout; separate rerun completed successfully (28.433s elapsed, not an engine benchmark). Three logs and eight code/build/manifest blobs verified against local Git hashes.

## Full engine build handoff
Pinned manifest enumerates the exact Makefile and 19 src blobs from the repository tree. Run on a trusted local Linux source checkout:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_v1129m.sh . /path/to/engine-build
```
Builds plain native, control native, control UBSan, control ASan+UBSan. Script shell syntax and missing-source preflight PASS; full compile NOT EXECUTED because full source checkout absent. Direct git ls-remote DNS failed; public archive and raw retrieval unavailable. No GitHub Actions or GitHub compilation. Existing source tree unchanged.

Reproduce actual component tests on the pinned checkout:
```sh
cd experiments/v11_28_hyperroot_binding
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Isrc tests/pcapng_inventory_probe.c -o /tmp/probe
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -fsanitize=undefined -fno-sanitize-recover=all -Isrc tests/pcapng_inventory_probe.c -o /tmp/probe_u
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie -Isrc tests/pcapng_inventory_probe.c -o /tmp/probe_a
python3 tools/test_capture_inventory_v1129m.py --probe /tmp/probe --probe /tmp/probe_u --probe /tmp/probe_a
python3 tools/test_offline_publication_v1129m.py --hyperroot /path/to/pinned/hyperroot --build /path/to/K-build --setup /path/to/K-build/setup
```
K build/setup instructions in V11.29L checkpoint. Actual engine runtime smoke, independent labels, complete engine-to-publication with authorized issuer, throughput/memory, false-positive metrics, full regression remain HOLD. Original corpus absent. Prior HyperROOT K qualification not rerun here. Physical NIC deferred. Next V11.29N: materialize full pinned engine checkout and actual offline corpus; run build, ordinary non-authorizing PCAP smoke, then independently reviewed signed historical end-to-end qualification. Do not equate synthetic container or publisher tests with real traffic.
