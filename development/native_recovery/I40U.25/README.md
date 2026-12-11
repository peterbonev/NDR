# U.25 — native verification-to-publication bridge

Checkpoint VERIFIED_ABSORPTION_BRIDGE_PASS_NATIVE_FOREST_HOLD. Experimental only, dev branch. nv_absorb invokes actual U.19 evs_verify before any U.24 publication or duplicate response. No caller-supplied receipt/boolean. The bridge streams the canonical header, verified reference records and receipt terminal seal, avoiding reopening the original transaction pathname after verification. No full envelope RAM copy or packet payload copies. Receipt generated in the same synchronous call. Compile-time wire ABI checks. Exact original bytes verified in tests. Low-level U.24 APIs are still present; this is not an in-process security boundary. Inputs (including reference array, descriptors, permit, spans and source directory contents) must remain trusted and immutable throughout the call. Independent permit issuance, source file durability after uncertain sync, and resistance to concurrent hostile mutation are not established. FAST mode intentionally has no payload integrity guarantee.

Executed locally against byte-identical reconstructed Git sources: strict C11 GCC O2, Clang O2, Clang ASan/UBSan O1. Each passed 34 assertion groups (102 aggregate); two native slab files, four synthetic frames, three selected contributions plus one unselected witness per mode. Tested wrong owner, authority and span length, valid transaction pointing inside record, ABORT, mutated transaction bytes, successful publication, byte-exact stored envelope, replay, separately valid conflicting authority under same key, reopen, forensic witness mutation rejection and expected FAST acceptance, final descriptor sync failure with duplicate recovery, and truncated slab refusal on replay. HOLD/duplicate/conflict checks include unchanged arena slot/end counters and no backend sync. No actual general-forest insertion, physical power loss, native traffic parser provenance, real PCAP or throughput qualification. Stored transaction does not persist complete independent descriptor/permit/span inputs; reopen is structural and replay requires U.19 verification again. Native source and inherited dependency Git blob hashes checked. Direct Git clone DNS blocked. Full repository regression not executed.

Reproduce from repository root on Linux with libcrypto headers:
    B=development/native_recovery
    cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Isrc/engine -Iinclude/index -I$B/I40U.20 -I$B/I40U.22 -I$B/I40U.23 -I$B/I40U.24 $B/I40U.25/test_verified_absorption.c src/engine/ndr_persistent_slab.c -lcrypto -o /tmp/u25
    /tmp/u25
Repeat with gcc and clang; sanitizer build with clang -O1 -g -fsanitize=address,undefined replacing -O2.

Pinned dependency blobs:
    ndr_arena_ref.h 3f78ea1874602cf863d1812988435426226c8450
    ndr_persistent_slab.h 1c258451a392a7f2650d109fb9e05bd964bf124c
    ndr_persistent_slab.c d0a5e43469543e7fe52b742541f3967bc1e696bb
    ndr_evidence_integrity.h 23ca4dbe7452a0de894d4d09e2613ab9d0754435
    ndr_evidence_manifest.h cf98b2b67a4a0a7eac27a4fbde92861600ccb341
    ndr_evidence_tx.h 775d828afad74bc8d1ea23003644d6bae44a0cc0
    ndr_evidence_slab_verify.h d441672180ae0867b70f7b6c9279c1580e7f5c26
    ndr_absorb_contract.h 65d80451143caba2a00bc3c9c9337260700b2bc3
    ndr_absorb_arena.h db6e71decd450ea991fcfdd6061111bd1cc59218
    ndr_absorb_radix.h df5d0fa6de29676b285de19823dd03a056a9a8ab
    ndr_variable_arena.h 1ae3c35eba44782e73a7aab12f6da8c97aedd08f

Next U.26: qualify native HyperROOT identity allocation and attachment API, and eliminate caller-dependent provenance recovery through durable immutable evidence descriptors. P2 denied.
