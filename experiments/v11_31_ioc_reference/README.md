# V11.31I40O — native TCP reconstruction owner span hooks

Checkpoint: `I40O_NATIVE_SOURCE_HOOK_CANDIDATE_DELIVERY_TEST_PASS_CATALOG_BUILD_HOLD`.

## Implementation
- Candidate native edits target exact Git blobs from NDR commit cc46e6659d0b36eced0863f97754e27c09063648. `tools/i40o_apply_native.py` validates baseline blob hashes and unique anchors before modifying the three native headers and adding `ndr_ioc_owner_span.h`. The package contains the patch recipe, independent of the checkout; apply to the unmodified V11.30-VLAN.5zs native engine source only. The optional observer is disabled by default; `hfx_l7_bind_ioc_span` may bind once after initialization and before session IDs have been issued.
- Selection is observed in `hfx_tcp_deliver` only after successful full `hfx_read_payload` and `hfx_ref_hold`, with trimmed native TCP sequence, reference offset, length, session, direction and delivered-byte offset. Existing native payload processing is unchanged. The callback receives a borrowed ref while the native owner holds it, and must synchronously map or independently retain it. Fixed caller-owned metadata logs retain stable source locators, not fds or packet payloads. Mapper identity, frame bounds, live-generation lease and catalog lifetime must be established by the actual capture owner. No database, mmap, locks, scheduler, allocation or I/O is introduced by this observer. A supplied callback is required to obey the same hot-path contract.
- Direction-level HOLD covers unsupported fragment pieces, midstream, read/retain failures, conflicts, reference gaps, pending overflow and older retransmissions whose complete overlap is not covered by the last retained native segment. The latter is a conservative evidence-policy change only: native selection is unchanged. SEAL records the observed prefix, not object completeness, and is idempotent. Forced destroy, disabled direction, pending gaps/FIN, reset, midstream or incomplete stream are HOLD where evidence exists. Late SELECT after sealing poisons the observer epoch. Failed mapping/capacity causes sticky epoch failure. A cold consumer MUST reject a failed epoch or held/unsealed evidence and independently verify L7 object boundaries, native persistent refs and historical IOC membership. No live authority.
- The actual native packet-worker catalog, registration in worker init, native DNS/TLS/HTTP event-boundary hooks and conversion to persistent I40N `nj_span` objects remain HOLD. A test mapper is not a trusted production catalog. Session IDs are shard-local; run/shard identity is externally required. Pool rollover, live frame-lease lifecycle, whole-session memory limits and concurrency of the production collector are unqualified. An overflow conservatively invalidates the entire observer epoch. Earlier reference selector continues to reject unsupported IP fragments/extensions and remains a cold path.

## Reproduction
From this directory on Linux:
```
sha256sum -c SHA256SUMS
sh tests/run_owner_span.sh
sh tests/run_commit.sh
sh tests/run_span_select.sh
```
To reproduce the native source candidate on a fresh checkout of cc46e6659d0b36eced0863f97754e27c09063648:
```
python3 tools/i40o_apply_native.py /path/to/experiments/v11_30_vlan5zs_engine/src --check
python3 tools/i40o_apply_native.py /path/to/experiments/v11_30_vlan5zs_engine/src
```
The native delivery-function test uses an excerpt of the pinned baseline `hfx_seq_delta` and `hfx_tcp_deliver`, applies the same three edit anchors used by the full patch, and compiles with controlled dependency fixtures. It does NOT compile the complete native engine. The baseline excerpt is compared with the remote source before Git publication. Real native engine build and worker activation must be qualified separately.

## Executed evidence
- `evidence/owner-span-I40O.log`: five grouped checks in strict C11 and clang ASan/UBSan, covering trimmed spans, exact retransmissions, sequence wrap, older overlap, conflicts, read/retention errors, mapping failure, overflow, midstream, seal, late delivery and disabled observer compatibility.
- `evidence/commit-I40O-rerun.log`: inherited durable commit/recovery suite passed in both builds, including 160 mutation and 159 torn suffix cases.
- `evidence/span-I40O-rerun.log`: all four IPv4/IPv6 untagged/stacked VLAN native slab-to-attestation profiles passed in both builds.

## Qualification boundary
P0 native source hooks are a candidate; the native reconstruction owner delivery excerpt is tested against fixtures, not a fully compiled or running native engine. Trusted catalog integration, actual worker observer binding, full native engine build, object boundaries, HyperROOT absorption and alarm/quarantine integration remain HOLD. P1 real PCAP and P2 entry remain unqualified. Direct Git cloning still fails DNS and codeload archive retrieval was unavailable. No GitHub Actions, live capture, malware execution or automatic alarm authority. No full inherited store or ThreadSanitizer suite rerun in I40O.
