# NDR V11.29D checkpoint (2026-12-01)

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). Upstream development branch ndr-v11-29-reservation is now at 66efcd7f96609f8cfa49cbb8944ec1551f055911.
Report: https://github.com/peterbonev/hyperroot/blob/66efcd7f96609f8cfa49cbb8944ec1551f055911/docs/NDR_EVIDENCE_ROOTS_V11_29D.md

DISK_REGISTRY_COMPONENT_PASS: experimental combined reservation and immutable binding record in caller-owned EOF region. Native, UBSan, ASan+UBSan each passed four bindings across three roots, actual child process commit/exit, stale-state rejection, reopened file and cleared RAM registry reconstruction, stable idempotent retry, direct placement reads, 2048 bit mutations and 255 partial-tail lengths. Published source/test blob IDs match executed bytes. The external source verifier and identity validator were test doubles.

CANONICAL_FOREST_HOLD: prototype requires trusted boot/prefix and exclusive global writer/ID interval supplied externally. It does not finalize canonical boot/slab ABI or solve global allocator routing, whole-record rollback, native-ID lookup, multi-slab growth, syscall error injection, or physical power-loss qualification. No separate store, new hash, scheduler, mmap, GitHub Actions, live NIC, kernel replay or live mitigation. Direct clone DNS unavailable.

Next V11.29E: actual signed upstream backend integration with multi-run restart and syscall failure injection. Full NDR integration and independently labeled corpus remain HOLD; physical NIC deferred.
