# V11.23 — TLS segmentation invariance hardening (2026-12-01)

Status: TARGETED_LOCAL_PASS; full integration/corpus HOLD.

Parent checkpoint: 101b02970afb9ac35ad06aec8ec02583ad5077fb.
Original source blob f4b273415c6a99368e8e8769be4fb22135f0bb01 was byte-for-byte reproduced locally. The original source fails the new regression. The fixed source blob is 8a7dc98c2f384de7a4efb460bdbae19f83bcfb84, regression source blob b0dfe9f3880907750e3710ff57417977c20eb011.

After the first bounded Hello completes, remaining bytes of that TLS record must be opaque to the Hello parser, exactly like subsequent records. The old inner loop could continue parsing trailing handshake bytes when delivered in the same chunk, leaving spurious partial handshake state. The fix consumes the rest of the current chunk without changing TLS record framing, allocation, or concurrency.

Local GCC strict C11 -Wall -Wextra -Werror -pedantic: 365/365 cases PASS; UBSan: 365/365; combined ASan+UBSan: 365/365. Synthetic fixtures cover both Hello types, three record layouts, all two-chunk splits and byte-at-a-time delivery. These are unit-level tests, not real network evidence. The new make test_tls_chunks target is wired into make test; the full inherited build and test suite have not been executed in this session.

No GitHub Actions, live NIC, packet replay through the OS stack, or network mitigation. Repository checkout DNS failed locally, and original capture corpus is unavailable. Inherited V11.22 reports are historical, not V11.23 qualification evidence. Remaining priority: reconcile 19,487 flow overflow events and 35,978 fragment HOLD events from V11.22; implement bounded UDP fragment/L7 processing, independently proven attack windows, and general HyperROOT integration before physical NIC qualification. TLS decryption, full later handshake validation and encrypted L7 remain outside this fix.
