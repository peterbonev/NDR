# V11.31I40R — offline screening call-site and combined qualification harness

Checkpoint: `I40R_OFFLINE_CHAIN_PASS_NATIVE_SCREEN_BUILD_HOLD`.

## Implementation
- Base I40Q archive verified 157/157. Native NDR candidate branch parent `7d409e1e9408ebf929c7fe1a1ec360f56af0fb11`; native main blob `f2c7bc7f0f0df1453e7ad06121187f6df7a31f10`. Source recovery attempts and blockers in `evidence/native-blockers-I40R.txt`.
- `native/ndr_ioc_offline_worker.h`: candidate-only historical screening, one registered reader per native track-0 shard, 16 packet metadata entries, flush at full batch or native batch boundary. Copies compact validated metadata while native slot is owned, not frame or payload pointers. Capture index is a run-local label, not a durable identity. Original PCAP clock supplies IOC expiry. Missing/unvalidated metadata is HOLD; non-IP is SKIP. Reader must pin exact read-only historical generation. Counts are separate from alarm authority. No automatic retention or mitigation, and no new workers, locks or disk operations in screening. The full actual PacketRecord declaration used in unit test matches Git blob `f817df3fb588b89b4c5b595434a350f38e6c6f13`; VLAN declarations are copied native ABI types.
- `tools/i40r_native_edits.json`: exact anchor edits to existing `ndr_live_pools.c`. Optional `HFX_IOC_OFFLINE_ENABLED` compilation; explicit `--ioc-journal`, `--ioc-generation`, `--ioc-capacity`, `--ioc-arena-bytes` (all uint32 values except path). Uniform nonzero root capacity required and matching boot; historical journal assumed trusted/quiescent, no native live absorption. Screen after native slot-generation validation and before `complete_slot`, track 0 only, flush each batch and close at worker exit. Cold open and registration before starting workers; after join count conservation against native track-0 packets, errors make exit nonzero. JSON `ioc_screen.authority=false`. Reject legacy retention configuration when screen enabled. Preserve existing explicit fast-only/offline-only gates; default build remains unchanged. This is a source candidate, not an executed native engine.
- `tests/offline_chain.c`: single executable uses the exact patched native TCP delivery function, actual native frame pool and slab code, I40H metadata IOC lookup, I40O observer, I40P catalog, I40Q exact-scope admission, I40N independent span selector, independent HTTP URL derivation, historical IOC journal and durable attestation recovery. Four synthetic IPv4/IPv6 VLAN depth 0/2 profiles, two authorized packets persisted per profile; overlapping segment trimmed, exact retransmission omitted, TCP wrap tested, unrelated source port hits IOC yet denied export, candidate without admission denied, delete revokes lookup, recovered packet catalog and spans match owner selection, forged HTTP key rejected, zero leases. Native surrounding TCP session/HTTP parser and independent authority issuer are controlled fixtures; known fixture event boundaries and trusted capture identity. Synthetic frames in memory, not real PCAP; no claim of native production detection. Cold operations are serial in harness, not a solution to production revocation/export races.

## Reproduction
```
sha256sum -c SHA256SUMS
sh tests/run_offline_worker.sh
MODES=tsan sh tests/run_offline_worker.sh
sh tests/run_offline_chain.sh
sh tests/run_owner_span.sh
sh tests/run_adapter.sh
sh tests/run_commit.sh
```
Worker test: 40,012 metadata inputs per build, 8,004 candidates, 16,004 misses, 8,004 skips, 8,000 holds; no errors. GCC strict C11, Clang ASan/UBSan and GCC TSan all passed. Combined chain: four profiles in normal and sanitizer build (eight total); actual selected frame leases and actual forensic slab recovery. Inherited normal/sanitizer delivery, PCAP adapter and durable publication passed; synthetic PCAP 10/10, 50,000 decoder mutation cases and 319 attestation fault cases per build. Full inherited store suite not rerun. No end-to-end throughput claim.

## Native build procedure — NOT executed in this environment
On local NDR checkout at I40R candidate commit, with GCC/Clang, Python 3, POSIX/Linux, libcrypto headers:
```
sh experiments/v11_31_ioc_reference/tests/build_native_i40r.sh "$PWD" /tmp/ndr-i40r-smoke
```
Builds native main in default and opt-in modes, creates synthetic fixture journal and PCAP, executes explicit FAST offline-only smoke, checks candidate counts and conservation. Strict warnings may expose pre-existing native issues. No live or forensic mode bypass. The native source patch script can apply anchors only to exact I40Q baseline; on published I40R checkout edits already present.

## Qualification boundary
Full native engine compilation and integrated replay NOT executed; local DNS and prior archive raw materialization blocked. Native main's forensic-default gate remains HOLD. Production packet catalog registration, native L7 parser callbacks/object boundary binding, independent exact-source issuer, synchronized revoke/export and native HyperROOT mutation still HOLD. No real benign/malicious PCAP corpus accessed. No P1 accuracy, false positives or throughput qualification; no P2 entry. Current build supports only bounded candidate screening against historical reference root. No GitHub Actions, no automatic quarantine, no active network operations. No production authorization from synthetic evidence.
