# V11.28 — HyperROOT native identity binding

Status: TARGETED_NATIVE_AND_SIGNED_FIXTURE_PASS; full NDR engine, general forest persistence and real corpus HOLD.

Parent NDR: 5bc9fd893d46a9c385286f3a7e656efffaf5eaf8. Authoritative implementation: peterbonev/hyperroot commit db88f1d66dbb5bd8d9ec18179b3aa7b5db1ccfab (main verified). See https://github.com/peterbonev/hyperroot/blob/db88f1d66dbb5bd8d9ec18179b3aa7b5db1ccfab/docs/NDR_EVIDENCE_ROOTS_V11_28.md .

The original external evidence ID encodes root and ordinal. It must not be used as the native NodeID: upstream identity explicitly separates identity from address/topology. The upstream implementation adds a canonical 96-byte big-endian binding containing independently supplied native identity, external destination locator, original source-run locator, historical-only flags and existing source-record digest. It does not allocate or durably register native IDs, create a new store, generate new hashes, change the existing proof store, or grant live proof authority. Resolve requires a trusted registry's expected IDs and key, reverifies the source and rejects any mismatch, zeroing output on HOLD.

The upstream V11.22 descriptor had required the original source locator to equal the destination locator. This breaks after a second run is appended into the same evidence root. V11.28 separates both and verifies root/ordinal/vector consistency. No NDR packet-path or root binary ABI changes. The inherited NDR standalone V11.20 bridge remains historical; the upstream pinned implementation is authoritative for the new binding.

Actual local evidence:
- Native, UBSan and ASan+UBSan unit builds PASS using exact upstream identity source, controlled verifier double, 768 single-bit mutations rejected and 96 truncations rejected per configuration.
- Native and UBSan shared libraries linking actual upstream evidence backend PASS one end-to-end multi-run signed fixture test each. Two runs x three roots (six synthetic records), idempotent retry, old binding stability, distinct original/destination IDs, wrong key, writer lock, corrupted record, torn tail and reordered directory rejection. No real attacks proven.
- Published adapter, test and backend blobs matched the locally tested versions. Test sources are in upstream, not copied into a second implementation.

Reproduce: from an independently checked-out upstream tree at db88f1d66dbb5bd8d9ec18179b3aa7b5db1ccfab, run make test-ndr-binding. This stage does not claim that the full HyperROOT model forest, its durable allocator/recovery, or the full NDR engine was built. Direct clone remains DNS-blocked in the local environment, but the upstream component and signed fixture were reconstructed from verified Git blobs and executed locally. Original PCAP corpus unavailable. No GitHub Actions, live NIC, kernel replay or automatic mitigation.

Next: general forest registration/immutable placement and durable ID allocation/recovery; full NDR regression and original independently labeled corpus before production qualification.
