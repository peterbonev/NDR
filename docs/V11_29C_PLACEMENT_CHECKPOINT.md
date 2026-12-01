# NDR V11.29C checkpoint (2026-12-01)

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). Upstream development branch ndr-v11-29-reservation is now at 425a8d3ae5f963975b699e67ba130d6ce41aca36.
Report: https://github.com/peterbonev/hyperroot/blob/425a8d3ae5f963975b699e67ba130d6ce41aca36/docs/NDR_EVIDENCE_ROOTS_V11_29C.md

TARGETED_PLACEMENT_PASS: native root mapping, unchanged V11.28 binding bytes, caller-owned immutable placement interface, direct pread by trusted slab/offset, revalidation and zero output on failure. Native, UBSan and ASan+UBSan each passed three mapped roots, fixture disk write/reopen, 768 single-bit mutations and negative root/slab/offset, duplicate, verifier failure and short-read cases. Published code/test blobs match executed bytes. Source verifier, identity validator and registry writer were test doubles; fixture registry was not persisted.

CANONICAL_FOREST_HOLD: authoritative global reservation/placement transaction, canonical boot/slab and registry ABI, global identity uniqueness, restart recovery, signed multi-run absorption and full engine regression remain unqualified. No separate store, new hash, scheduler, mmap, GitHub Actions, live NIC, kernel replay or live mitigation. Direct clone DNS unavailable.

Next V11.29D: implement the authoritative shared writer and boot/slab registry ABI, recover durable mappings, integrate signed multi-run absorption with idempotent retry and direct address reads. Physical NIC remains deferred.
