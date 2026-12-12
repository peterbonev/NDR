# V11.31I40U.37 — native identity grant binding

Checkpoint U37_IDENTITY_BINDING_COMPONENT_PASS_NATIVE_INTEGRATION_HOLD. P2 denied. No main promotion.

HyperROOT pin 4edf3e443828eb6f9e891142e8beeb3f0e0519d3, branch dev/ndr-native-attachment.
https://github.com/peterbonev/hyperroot/blob/4edf3e443828eb6f9e891142e8beeb3f0e0519d3/docs/IDENTITY_BINDING_U37.md

U.36 native registry now binds each committed identity grant to one deterministic child directory with immutable parent and child claims. Duplicate create and loss/replacement of the directory fail closed. Component tests against exact identity headers: GCC/Clang optimized, Clang ASan/UBSan, 67 parent check groups per build (201 aggregate), plus forked process reopen. All three tested source blobs verified against published files. U.35 exact-source matrix remains historical, not rerun.

Native grant-bound ledger path and legacy entry guards implemented, but NOT compiled/run in this turn. New test covers separate native Root allocation, descriptor boundaries, identity-field mismatch before source verification, legacy bypass and replay. No component PASS inherited by integration. Direct Git access failed DNS; no previous local snapshot available. U.32 still uses its existing provisioning interface, not the new grant-bound API.

Next U.38: acquire exact updated native dependencies, run native grant test and U.35/U.36/U.37 regression matrix, fix failures, migrate U.32 actual-verifier path, qualify interrupted provisioning. Migration requires independently audited high-water marks; no migration or renumbering yet. Installation-wide enforcement requires all owners to consume this registry. No physical power loss or full engine/real PCAP qualification. P2 denied.
