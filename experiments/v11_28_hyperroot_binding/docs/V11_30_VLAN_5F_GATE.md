# VLAN.5f — reusable pool extraction and packet adapter

Component PASS; full-engine integration HOLD. Baseline main e3c4b245fb859cb1c1ea16b963ee38d58f339890. Historical overlay inputs unchanged.

New headers:
- src/ndr_vlan5_pool.h (blob 426566e1ab40b874a95ccc0919a848727ca6d7f5): extraction from VLAN.5d/.5e; SC atomic root/node exchange, generation/pin/epoch logic, fixed capacity, allocation/unsupported-atomic status, explicit worker registration and release, non-creating and non-refreshing lookup, generalized source key. Uses GCC/Clang popcount builtin; C11 builds tested.
- src/ndr_vlan5_packet.h (blob e801ae4221e71af8f5d5ff164556aa6e020d97e9): PacketRecord metadata adapter preserving existing service/reflection/protocol selection and monitor vector mapping; exact ordered VLAN namespace; cross-target packet denial. Does not read or mutate packet bytes.
- Frozen dependency src/ndr_vlan.h (blob 91aba73c08d6a36a3b91136eb0ff1588bb585bb3).

Local test with -DNDEBUG (independent CHECK assertions), -std=c11 -Wall -Wextra -Werror -pedantic -pthread: native, UBSan, ASan/UBSan, TSan each exit 0. Per build: 4000 per-packet concurrent source observations, 800000 bytes, eight workers, two VLANs, exact counters. Combined 16000 observations and 3200000 bytes. Also tested invalid capacity, missing lookup, duplicate registration, dependent source pin, stale token, source port separation, IPv6 TCP, cross-domain rejection, reserved VID, no-refresh structural TTL, exact expiry and generation recycle. Test uses a minimal PacketRecord fixture, not the actual engine ABI. No new claim about complete alarm race coverage or throughput. Prior .5e race tests remain historical evidence.

Reproduce: sh tools/test_vlan5f.sh

## Remaining HOLD / proposed VLAN.5g
Local GitHub clone blocked by DNS. Existing pinned engine overlay not modified, and old ndr_attack_index.h and ndr_scope_monitor.h are not wired into the new pool. Do not enable a parallel authority. Map the real engine worker IDs and packet metadata to tokens, migrate target/source counters, first observation and proof state, monitor evidence/rate/episode statistics, report and loss accounting, then bind monitor transition and proof publication to the authoritative epoch/generation. Re-run prior .5e concurrency suite against extracted implementation and full offline PCAP/PCAPNG replay. Test allocation failure, actual worker count/cancellation, source recycle and version/serial exhaustion, as well as mixed lifetimes and read-only recovery. No claims of wait-freedom, production readiness, live capture or detection accuracy.

Decision: additive staging headers preserve pinned historical blobs; no runtime behavior change or GitHub Actions. Forensic default and packet immutability remain unchanged; fast NDR hashing policy is not modified.
