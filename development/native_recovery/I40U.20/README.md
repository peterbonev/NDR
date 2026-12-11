# V11.31I40U.20 — experimental absorption contract

Checkpoint: CONTRACT_MOCK_PASS_NATIVE_FOREST_HOLD. Development only; no main promotion.

The current HyperROOT hr_ndr_import_verified API accepts older signed root/journal/key files. hr_ndr_binding_prepare/resolve is historical-only; no compatible general-forest atomic publication API has been established. The new interface does not implement a forest backend or call U.19 itself. The caller must establish U.19 verification, immutable inputs and exclusive ownership for the duration of publication. Framing checks are not authentication, and forensic synthetic test seals are not valid cryptographic seals.

The idempotency key is run UUID plus transaction number. This requires global uniqueness of the run and transaction identity. Exact bytes must be compared for reuse of that key; same evidence under a different transaction is not deduplicated. FAST zero seals cannot establish content authenticity. The backend must allocate independent native RootID/NodeID and atomically persist key, identity and evidence references. No new payload storage or persistent state machine is introduced by this interface. Successful IDs must be neither zero nor UINT32_MAX/UINT64_MAX. No receipt confers live attack authority.

Local strict C11 GCC and Clang optimized builds and Clang ASan/UBSan each passed 534 assertion groups, including both modes, truncated lengths, malformed fields, duplicate/conflict cases, invalid identities and simulated uncertain publication. Test backend is single-threaded, in memory and one-key only; no actual power-loss, concurrent insertion, durable recovery, full NDR build or real corpus tests. Direct Git clone blocked by DNS. Remote source blob hashes match locally tested files: 65d80451143caba2a00bc3c9c9337260700b2bc3 and d594b4c7ad8357fae8e03d3ba84f6bab2f3fca16.

Reproduce from this directory:
```sh
gcc -std=c11 -Wall -Wextra -Werror -pedantic -O2 test_ndr_absorb_contract.c -o /tmp/u20 && /tmp/u20
clang -std=c11 -Wall -Wextra -Werror -pedantic -O2 test_ndr_absorb_contract.c -o /tmp/u20 && /tmp/u20
clang -std=c11 -Wall -Wextra -Werror -pedantic -g -fsanitize=address,undefined test_ndr_absorb_contract.c -o /tmp/u20 && /tmp/u20
```

Next: integrate directly with evs_verify and pinned immutable inputs; implement actual native general-forest publication, replay identity index, durability and restart recovery; qualify concurrent insertion and crash fault injection before release. P2 denied.
