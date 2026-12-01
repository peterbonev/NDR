# NDR V11.29G checkpoint (2026-12-01)

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). HyperROOT experimental integration branch ndr-v11-29-reservation is at c102693ba89158e3c80ee59df2a6b49dbfccac8b.

Report: https://github.com/peterbonev/hyperroot/blob/c102693ba89158e3c80ee59df2a6b49dbfccac8b/docs/NDR_EVIDENCE_ROOTS_V11_29G.md
Executed log: https://github.com/peterbonev/hyperroot/blob/c102693ba89158e3c80ee59df2a6b49dbfccac8b/tests/reports/ndr_owner_v1129g.log
E regression: https://github.com/peterbonev/hyperroot/blob/c102693ba89158e3c80ee59df2a6b49dbfccac8b/tests/reports/ndr_registry_v1129g_regression.log
F regression: https://github.com/peterbonev/hyperroot/blob/c102693ba89158e3c80ee59df2a6b49dbfccac8b/tests/reports/ndr_slab_set_v1129g_regression.log

OWNERSHIP_COMPONENT_PASS: locally executed strict C11 native, UBSan and ASan+UBSan all PASS for G, E and F (9 suite executions). Four new source/test files match locally computed Git blob IDs. Durable nonoverlapping NDR intervals and unique model/NDR root grants within a single trusted catalog; unique SlabIDs, ordered registration and capacity checks; competing independent process lease rejection; wrong-object detach and incomplete registration rejection. Full record process exits before fdatasync at catalog reservation and first append into a newly registered slab recovered original IDs; 73-byte partial slab write and torn catalog rejected without production repair. Actual signed evidence backend and fixture boot verifiers.

Experimental decision: independent NDR IDs use high word 0xffffffff, disjoint from R8 valid model-root/depth IDs. The 128-byte ownership record is a proposed codec in an existing caller-owned forest EOF region, not a canonical disk format or additional standalone persistent store. Existing 256-byte evidence record unchanged. At most 32 owners, 256 registered slabs, one attached set; pre-provisioned slab extension within fixed reserved capacity. No packet path changes.

CANONICAL_FOREST_HOLD: legacy raw allocation and model-root entry points not routed through the catalog; alternate catalog/bypass prevention, trusted initial root watermark, canonical boot and physical slab identity, existing identity migration, global cross-owner evidence deduplication, whole-record rollback, durable file creation and physical power loss remain unqualified. Advisory leases exclude only cooperating writers. Full NDR integration and independently labeled PCAP corpus remain HOLD. No GitHub Actions, scheduler, mmap, database, kernel replay or live authorization. Direct clone DNS unavailable. Physical NIC remains deferred.

Next V11.29H: route actual model and NDR root allocation through a single authoritative forest ownership contract; canonical boot/physical slab identity validation and bypass tests.
