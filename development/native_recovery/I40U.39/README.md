# V11.31I40U.39 — local Git recovery and independent pin verification

Checkpoint: U39_LOCAL_GIT_RECOVERY_TOOL_PASS_EXPANDED_NATIVE_MATRIX_HOLD.
P2 admission: DENIED. No main promotion.

## Implemented and executed

The local Git recovery wrapper exports exact regular blobs from the pinned NDR and HyperROOT commits without checking out or modifying either repository. It independently reconstructs the expected manifest from Git objects, compares all snapshot bytes, rejects symlinks, nonregular or unexpected files, and rejects a mutually altered source and manifest. Git replacement objects and inherited GIT_* environment variables are disabled. The U38 runner is read from the pinned NDR commit and its blob ID checked before execution. U38 compiler flags, tests and source pins are unchanged.

Local command: python3 qualify_local_git.py selftest
Result: U39 local Git recovery selftest PASS: 17 checks.
The selftest uses two temporary synthetic repositories, not NDR or HyperROOT native test fixtures. Tested local wrapper Git blob: 4341b0582859fba464627a2b81e7f939d329c76b (matches dev commit a3992b1f36bd76cadeeabf10872a69d045df1076).
SHA-256: 8219e6ff03c0ff01137f52e26b12d7b10c9024823319c8659ea1b8bbf3f6d3a8.

## Run on a trusted Linux host

From the NDR dev worktree, with both repositories already fetched and GCC, Clang and OpenSSL development headers available:

```sh
tool=development/native_recovery/I40U.39/qualify_local_git.py
python3 "$tool" selftest
python3 "$tool" export /tmp/u39-snapshot --ndr /path/to/NDR --hyperroot /path/to/hyperroot
python3 "$tool" qualify /tmp/u39-snapshot --ndr /path/to/NDR --hyperroot /path/to/hyperroot
```

The destination must be absent for export. The pinned commits must exist in the local Git object stores. The wrapper uses no API token. The U38 runner is pinned at NDR 036722bb65c2022c496342d098dee557c21b744c, blob daa6f875abb507570b49542ca412fbd3d9348730. It retains NDR source 89714e8ff77625a5ff329f28a0fe8cef7294736b and HyperROOT source 4edf3e443828eb6f9e891142e8beeb3f0e0519d3.

The host and Git object stores must be trusted, and no concurrent writers may modify the snapshot during qualification. This is not a filesystem adversarial-mutation or power-loss guarantee. Do not commit the exported HyperROOT source snapshot to NDR.

## Remaining blockers

Direct GitHub access from the local execution container failed DNS resolution. The existing NDR cloud execution workspace also refused execution due to exhausted credits. GitHub connector read/write access worked, but no complete pinned source snapshot was transferred to a compiler host in this turn. Real pinned export, runner invocation and all 27 expanded native configurations remain unexecuted here. The U38 adapter has not been newly compiled, modified or qualified. No new native PASS claim, full-engine build, real PCAP, live capture or power-loss claim. The next gate is to execute all 27 configurations with exact pinned sources and correct any adapter or fixture issues. P2 remains denied.
