# NDR V11.29B checkpoint (2026-12-01)

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). Upstream development branch ndr-v11-29-reservation is now at 0df881aefc959e162154c1dcf35454e967c43d5c.
Report: https://github.com/peterbonev/hyperroot/blob/0df881aefc959e162154c1dcf35454e967c43d5c/docs/NDR_EVIDENCE_ROOTS_V11_29B.md

DISK_COMPONENT_PASS: actual temporary file append, fdatasync, reopen, child process exit, 128 sequential reservations, 512 single-bit mutations and 63 partial-tail lengths per native/UBSan/ASan+UBSan build. Published code/test blobs match local test. No production forest writes.

CANONICAL_FOREST_HOLD: upstream general forest C1/C3/C10 layout still open. Experimental caller-owned tail region does not define the canonical forest ABI or authenticate global watermark, prefix, exclusive lease, whole-record rollback. No separate store created; no physical power-loss qualification. Full NDR integration and original corpus not rerun. No GitHub Actions, live NIC, kernel replay or live mitigation. Direct clone DNS unavailable.

Next V11.29C: canonical boot/record registration and writer contract, immutable binding placement, global allocator routing, recovery and direct lookup. Keep physical NIC deferred until offline completion.
