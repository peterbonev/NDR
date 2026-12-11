# U.32 — namespace-bound native ledger bridge

Checkpoint U32_LEDGER_BRIDGE_IMPLEMENTED_QUALIFICATION_HOLD. Development only, no main promotion.

HyperROOT dependency pinned at cca5e741c5ab760dfbc1c3e99b18a780053506a6 on dev/ndr-native-attachment. Its new hr_ndr_ledger_open_bound API rejects a null/zero expected namespace, checks provisioning namespace before file creation and compares the stored boot namespace before native reopen or recovery writes. Original U.31 open remains for compatibility; no independent authentication or rollback protection.

ndr_ledger_bridge.h uses the recovered Np catalog, U.27 registry and the actual nb_verify callback (U.19 slab verification plus byte-for-byte staging transaction comparison). It snapshots the expected namespace and checks catalog count/pointer, directory identity and registry namespace on each verifier/absorb entry. It calls ledger_attach exclusively for native creation and checks ledger count/hold before staging work. Reopen requires NULL provision, not caller native count, geometry, allocator seed or capacity. The catalog and source owner must remain immutable and alive while borrowed; this is a serialized trusted cold path, not a process security boundary. Existing U.29/U.30 APIs remain available, and the engine is not yet migrated.

test_ledger_bridge.c adapts U.30's real-verifier suite for two evidence modes and fresh executable create/replay. It adds wrong initial namespace rejection before publication file creation, wrong reopen namespace rejection before verifier invocation, unchanged file lengths and runtime catalog namespace drift refusal. Tests authored, NOT compiled or run in this session. Direct Git access in the execution container failed DNS; source inspection and remote commit verification only. Do not inherit U.30/U.31 pass counts for U.32.

Reproduce from complete Linux checkouts (not executed here):
    B=development/native_recovery
    H=/path/to/hyperroot
    cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Isrc/engine -Iinclude/index -I$B/I40U.20 -I$B/I40U.22 -I$B/I40U.23 -I$B/I40U.24 -I$B/I40U.25 -I$B/I40U.26 -I$B/I40U.27 -I$B/I40U.29 -I$B/I40U.30 -I$H/include $B/I40U.32/test_ledger_bridge.c src/engine/ndr_persistent_slab.c $H/src/foundation/hr_ndr_ledger.c $H/src/foundation/hr_ndr_native.c $H/src/foundation/hr_node_store.c $H/src/foundation/hr_node_backing.c $H/src/foundation/hr_unattached_node.c $H/src/foundation/hr_arena.c $H/src/identity/hr_identity.c $H/src/descriptors/hr_descriptor.c $H/src/realization/hr_realization.c -lcrypto -o /tmp/u32 && /tmp/u32
Repeat with clang and clang -O1 -g -fsanitize=address,undefined replacing -O2. Rerun U.30 and U.31 suites unchanged; add real-verifier fault injection at all ledger synchronization boundaries, including interrupted intent recovery with wrong namespace, and integrated cold restart qualification. Do not advance to release until actual compilation and regression pass.

Remaining: engine-wide single entry point and legacy bypass elimination, installation-wide exclusive NodeID/descriptor range allocator, global anti-rollback and complete forest integration, full-source/physical power-loss and real PCAP qualification. P2 denied.
