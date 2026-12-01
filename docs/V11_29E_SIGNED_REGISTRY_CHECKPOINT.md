# NDR V11.29E checkpoint (2026-12-01)

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). HyperROOT experimental integration branch ndr-v11-29-reservation is at 15774c2ab3a0565ca9ccad4d126a7261a279b25a.

Report: https://github.com/peterbonev/hyperroot/blob/15774c2ab3a0565ca9ccad4d126a7261a279b25a/docs/NDR_EVIDENCE_ROOTS_V11_29E.md
Executed log: https://github.com/peterbonev/hyperroot/blob/15774c2ab3a0565ca9ccad4d126a7261a279b25a/tests/reports/ndr_registry_v1129e.log

SIGNED_REGISTRY_COMPONENT_PASS: strict native C11, UBSan, ASan+UBSan locally passed against real upstream identity and OpenSSL Ed25519 backend (15 input files verified against Git blob IDs). Two distinct synthetic signed runs; six persistent native identities across three roots; fresh processes and reopened fds; duplicate imports and byte-stable retries; direct reads; source/destination ordinal distinction; wrong-key and forged signature rejection (including a fresh registry); no-byte EIO, partial 73-byte write, full-write ambiguous EIO, fdatasync EIO, both EINTR cases and recovery sync failure. Invalid initial sentinel rejected; final usable NodeID survives restart and exhaustion does not wrap. No ID or location exposed on ambiguous failure. Complete unacknowledged record recovers same ID, partial tail remains unchanged HOLD. No test doubles for identity or signature verification.

CANONICAL_FOREST_HOLD: externally supplied trusted boot prefix and globally reserved interval/exclusive writer lease still prerequisites. Durable global allocator, canonical boot/slab integration, native-ID lookup, multi-slab growth, whole-record rollback and physical power-loss remain unqualified. Full NDR integration and independently labeled PCAP corpus remain HOLD. No GitHub Actions, live NIC, kernel replay or live mitigation. Direct clone DNS unavailable; local exact-source qualification used connector-retrieved bytes.

Next V11.29F: canonical boot/slab and global allocation/ownership integration with restart and slab-transition tests. Physical NIC remains deferred.
