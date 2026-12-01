# NDR V11.29A — native identity reservation checkpoint

Canonical cumulative packet engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). This checkpoint records a staged upstream component, not a new qualified packet-engine baseline.

Upstream HyperROOT branch ndr-v11-29-reservation, commit 7ac0147d05e9ae6f5e83e618176284623b69728c:
https://github.com/peterbonev/hyperroot/blob/7ac0147d05e9ae6f5e83e618176284623b69728c/docs/NDR_EVIDENCE_ROOTS_V11_29A.md

TARGETED_COMPONENT_PASS: exact published C11 guard and test plus blob-verified upstream headers passed native, UBSan and ASan+UBSan locally, each with 10,000 sequential reservations and simulated failure before and after the callback's in-memory commit, stale watermark, exhaustion and null inputs.

HOLD: real durable compare-and-append, general forest registration/immutable placement, persistent RootID and other allocator state, bypass prevention and process-restart recovery. The callback was a test double. No production integration, full engine regression or original corpus was run. Direct clone DNS failed. Physical NIC still deferred; no GitHub Actions, scheduler, separate persistent store, kernel replay or live mitigation.

Next: implement the authoritative forest callback using existing append-only boot/slab contracts, then exercise actual disk failure/restart boundaries and bind historical NDR evidence into predefined native roots. Do not silently advance the canonical checkpoint.
