# NDR V11.29N — pinned engine source capsule and offline acceptance

Status: SOURCE_CAPSULE_VERIFIED / NATIVE_COMPONENT_PASS / FULL_ENGINE_AND_CORPUS_HOLD.

Parent NDR 809a7ddf77d72156cbe7f397dabacdd27925030a. HyperROOT K authority unchanged at 2507b7ebbb98e1fd4dadf7531364b0a0569af14e.

## Source recovery
Direct git ls-remote in the execution container still fails DNS. Public archive and raw retrieval were also inaccessible. The GitHub connector successfully retrieved all 20 exact compiler inputs from the pinned V11.29M manifest, as base64; each returned blob SHA and independently recomputed SHA-1 over Git's blob header plus decoded bytes matched the manifest. The two immutable source capsules contain only those original bytes, not a second implementation. They duplicate the pinned build inputs for transport across offline environments, an explicit packaging decision. No packet-path edits. The full capsule files exist as repository blobs; they have not been materialized as local container files. No claim of full engine compilation.

Portable extraction uses a pinned manifest hash, exact commit and format identifiers, two distinct part IDs, bounded input sizes, path whitelist, duplicate JSON key/path rejection, per-source byte count and hash, complete inventory check before writing, exclusive destination creation and readback. On caught write failures it cleans up its own new destination. It assumes a trusted stable parent, not hostile concurrent filesystem writes or crash-atomic extraction. Git SHA-1 pinning is integrity comparison against trusted manifest, not an independently authenticated signing mechanism.

## Executed locally
Actual six baseline files manually reconstructed from connector text and verified with git hash-object: src/ndr_udp_checksum.h, src/ndr_udp_fragment.h, src/ndr_flow_pool.h, tests/udp_checksum_unit.c, tests/udp_fragment_unit.c, tests/flow_pool_unit.c. Nine successful strict C11 compiler/test executions (native, UBSan, ASan+UBSan for each unit). Each configuration: 130 checksum cases; 522240 final-boundary assertions; 8192 synthetic distinct flows with legacy overflow 256 versus current overflow 199, plus flow reuse/late/expiry/full invariants. This is a regression of existing code, not a new improvement or real-traffic result.

Extractor verified the actual 20-entry manifest and extracted a locally assembled three-source fixture made from pinned baseline headers, with 15 rejection cases including no destination overwrite. Full two-part capsule extraction not executed locally. Connector-side complete 20-source hash verification was executed. Scripts and logs matched the corresponding local Git blob IDs.

New smoke runner creates benign HTTP split-stream and DNS query/response fixtures in classic PCAP and timestamped PCAPNG. Local fixture-only mode passed: HTTP 6 records / 408 wire bytes, DNS 2 / 152, each in both formats. Actual V11.28 native PCAPNG reader probe from M matched both PCAPNG fixtures under native, UBSan, ASan+UBSan; no truncation. Full engine smoke runner defines 32 runs across four pinned binaries, two L7 modes, and four capture files; independently checks conservation, protocol parity, retirement and no live authorization. These 32 runs were NOT executed. Fixtures are synthetic, not independently labeled real captures. No real attack proven.

## Local qualification procedure
From the repository experiment directory, after obtaining both source capsules, the pinned manifest and scripts:

```sh
python3 tools/materialize_engine_v1129n.py qualification/v11_29n/source_capsule_part1.json qualification/v11_29n/source_capsule_part2.json --output /tmp/ndr-v1129n-source
sh tools/build_engine_v1129m.sh /tmp/ndr-v1129n-source /tmp/ndr-v1129n-build
python3 tools/smoke_engine_v1129n.py --build /tmp/ndr-v1129n-build --output /tmp/ndr-v1129n-smoke
```

Use new output paths; existing extraction/smoke directories are rejected. Requires local Linux, Python, C11 compiler, GNU linker and OpenSSL development headers for the control variants. No GitHub Actions, GitHub compilation, raw sockets or kernel replay in these commands.

## Remaining
Actual full-engine build, smoke execution, independently labeled offline corpus, full engine regression, independently authorized signed export to native publication, throughput/memory, false-positive metrics and physical power-loss qualification remain HOLD. Original real PCAPs are unavailable. Physical NIC remains deferred. No further isolated HyperROOT changes. Next V11.29O must materialize the full capsule in the execution environment (user upload or a normal local checkout), compile and execute the smoke and full regression; do not promote the component PASS to a full-engine PASS. Do not equate synthetic traffic with independently proven incidents.
