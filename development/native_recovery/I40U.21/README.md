# U.21 — file-backed atomic receipt publication candidate

Checkpoint: FILE_PUBLICATION_PASS_NATIVE_ARENA_HOLD. Experimental only. Use with the U.20 contract. Linux O_TMPFILE and procfs required. The caller must provide U.19-verified immutable bytes, a trusted directory and uniquely reserved native identity from an external allocator. No actual general-forest insertion, persistent native allocator or arena-offset NodeID index exists here.

One immutable metadata file per (run UUID, transaction number), exact canonical transaction bytes plus 32-byte identity header; packet payload is not copied. Sync anonymous file, link without replacement, sync directory. A duplicate compares all bytes before returning the existing identity; uncertain directory sync returns no identity. A restart can resubmit the same verified source to recover. No attached provisional node, database or application hash index. Directory lookup complexity is not guaranteed. Uniqueness across distinct keys depends on external allocation; identical evidence under different transactions is not deduplicated. The filename mapping is not the final HyperROOT architecture. Files are not authenticated independently; trusted immutable storage is required.

Local strict C11 GCC and Clang optimized builds and Clang ASan/UBSan each passed 32 checks (96 aggregate). Each run used real temporary files, both modes, reopen, exact duplicate/conflict, injected fsync failure before and after link, process exits at both sync boundaries, 16 competing publishers (1 created, 15 duplicate), and truncated record rejection. Synthetic transaction framing is not cryptographic or native slab qualification. Process exits are not physical power-loss tests. No full repository regression, actual allocator integration, real traffic or durability on physical storage tested. Direct clone failed DNS; published via GitHub connector, source blobs verified.

Reproduce from this directory:
    gcc -std=c11 -Wall -Wextra -Werror -pedantic -O2 -I../I40U.20 test_ndr_absorb_fs.c -o /tmp/u21 && /tmp/u21
    clang -std=c11 -Wall -Wextra -Werror -pedantic -O2 -I../I40U.20 test_ndr_absorb_fs.c -o /tmp/u21 && /tmp/u21
    clang -std=c11 -Wall -Wextra -Werror -pedantic -g -fsanitize=address,undefined -I../I40U.20 test_ndr_absorb_fs.c -o /tmp/u21 && /tmp/u21

Next: native append-only arena allocator and committed offset index; use atomic publication principles without adopting per-transaction files as the final store. Bind U.19 verified input directly and qualify restart/crash behavior. P2 denied.
