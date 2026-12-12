# U.34 — pinned source snapshot qualification route

Checkpoint U34_SNAPSHOT_TOOL_PASS_NATIVE_INTEGRATION_HOLD. No main promotion.

The U.33 integrated matrix still has not been run. Direct local Git access failed DNS and direct IP connection. Existing NDR ProductOS development sandbox could not start because its free credits are exhausted. HyperROOT is private; no third-party compilation service or public source copy was used. GitHub connector read both exact pinned trees and source include dependencies; 21 NDR files and 25 HyperROOT files are selected for the minimal matrix (46 files total, not full repository or engine builds).

qualify_snapshot.py obtains immutable commit/tree/blob objects using GitHub REST API, checks each selected file's Git blob SHA-1 and byte count before publishing a private local source snapshot, rejects missing/extra/nonregular/symlink files on verification, and runs five suites (owner, U.30, U.31, U.32, U.33) in three compiler configurations. No Git clone or git metadata required. The source manifest is derived from the trusted authenticated API and is a local integrity witness, not a signature; an attacker rewriting both manifest and sources is outside its guarantee. Token read from local GH_TOKEN or GITHUB_TOKEN; excluded from build environment. No credentials in the repository. Snapshot must remain trusted and immutable during build. Python is tooling only; production remains C11.

Execute on network-capable Linux with a local read token for both repos, Python 3, GCC, Clang, GNU-compatible linker and OpenSSL development headers:
    python3 development/native_recovery/I40U.34/qualify_snapshot.py fetch /tmp/ndr-u34-source
    python3 development/native_recovery/I40U.34/qualify_snapshot.py verify /tmp/ndr-u34-source
    python3 development/native_recovery/I40U.34/qualify_snapshot.py qualify /tmp/ndr-u34-source

The verify/qualify steps require no GitHub connection or token once the snapshot exists. Keep the private source snapshot private. Alternatively run U.33 qualify.sh with complete checkouts.

Executed in this session: 9 Python unittest cases PASS against mock API data, including corruption, truncation, wrong pin, missing/extra files, symlinks, existing destination and no compiler execution on an unverified snapshot. Exact published Python blobs match locally executed files. The existing native backing test binaries were rerun: 32 checks each in GCC/Clang/ASan+UBSan (96 aggregate); this is not new integrated qualification. Live snapshot export and 15-configuration build matrix remain unexecuted. Source include closure was inspected through the connector; link closure remains unqualified. No runtime architecture changes. P2 denied. Next: execute snapshot export and full integrated matrix with actual source, fix failures before identity allocator work.
