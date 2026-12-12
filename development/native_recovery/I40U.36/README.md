# V11.31I40U.36 — native installation identity range owner

Checkpoint: U36_NATIVE_IDENTITY_RESERVATION_PASS_PROVISION_BINDING_HOLD. P2 denied. No main promotion.

U.35 exact-source integration matrix previously recorded 15/15 builds and 2964 repeated checks, not rerun here. U.36 implemented in HyperROOT dev/ndr-native-attachment commit 15553c36fbd3bbc8d34f555016fe36d5d7819904:
https://github.com/peterbonev/hyperroot/blob/15553c36fbd3bbc8d34f555016fe36d5d7819904/docs/IDENTITY_OWNER_U36.md

Native append-only identities.hr reserves one RootID, one arena ID, variable N NodeIDs and 1+2N descriptor IDs per unique grant key. Initial high-water marks supplied once, reopen from immutable boot and reservation sequence. Complete surviving reservations recover same identity grant; no outputs on uncertain writes. Exact sorted non-hash index, cold exclusive owner, no mutable persistent counter. Three exact-source component builds (GCC, Clang and Clang ASan/UBSan) passed 170 parent checks each (510 aggregate), with six racing independent process reservations per build and pairwise non-overlap across all four identity kinds. Faults, wrong namespace, torn body, partial marker and sentinel bounds qualified. All three source blobs match tested local files. Direct Git access still blocked by DNS.

Not yet wired into native ledger or other native allocators: installation-wide uniqueness requires all owners to consume this registry and initial high-water marks to exclude all existing IDs. Same grant must not provision two directories; this is not yet enforced. Next U.37: enforce one grant-to-ledger binding with exact seed/capacity verification and qualify native allocation and replay across separately provisioned Roots. No real PCAP, live, physical power-loss or whole repository qualification in this stage. P2 remains denied.
