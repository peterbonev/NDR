# V11.31I40M — Historical intelligence journal identity

Checkpoint: `I40M_JOURNAL_IDENTITY_REFERENCE_PASS_NATIVE_OWNER_HOLD`.

## Implementation
- `hr_history_prefix` returns the exact immutable replayed byte prefix of a historical store, up to and including the requested committed generation. It returns no borrowed view for a live store. No change to live lookup or journal format.
- `nm_identity_measure` binds SHA-256 of that prefix, generation and prefix length to an independently assigned nonzero 128-bit journal ID. `nm_identity_match` verifies an externally trusted expected identity against the exact bytes used for replay; it does not re-open the file by pathname. Identical byte prefixes under distinct journal IDs are distinguished in the attestation, but catalog trust and identity uniqueness remain external requirements. SHA-256 is integrity, not authentication.
- `nm_attest` and `nm_attest_check` encode/verify a 160-byte canonical little-endian `NDRIOC03` metadata envelope for a previously durable I40J binding. Fields: journal ID, generation, replayed prefix length, SHA-256 prefix digest, L7 profile, reserved zero bytes, binding offset/length/digest and SHA-256 of envelope bytes 0..127. The trusted caller still has to verify the historical IOC match, actual L7 reconstruction, issued binding locator, and trusted catalog. No alarm or retention authority. This is a codec, not an atomic disk publisher; persistent attestation scanning and binding+attestation publication remain HOLD.
- No crypto added to packet-processing hot path. Existing store runtime has no new libcrypto dependency; only the separate cold-path identity module uses OpenSSL.

## Reproduction
From this directory on Linux: `sha256sum -c SHA256SUMS`, `sh tests/run_journal_identity.sh`, `sh tests/run_history_wire.sh`, and `sh tests/run_provenance.sh`. GCC-compatible C11, POSIX, OpenSSL libcrypto and clang ASan/UBSan.

## Evidence
- `evidence/journal-identity.log`: normal and ASan/UBSan PASS. Two different valid journals containing the same key, generation, record size and observation offset but different source digests are distinguished. Later and live stores rejected; wrong journal namespace, profile and binding digest rejected. All 160 single-byte envelope mutations and all 160 truncated lengths rejected in each build.
- `evidence/history-wire-I40M.log`: inherited DNS/TLS exact-key, 108 truncations, historical generation/offset/revocation/expiry/abort checks and native slab Ethernet/IPv4/TCP reconstruction PASS in both builds.
- `evidence/provenance-I40M.log`: inherited HTTP/object verification, 64 payload mutations, 464 binding mutations and 463 torn suffix cases plus actual native forensic slab resolver PASS in both builds.

## Remaining HOLD
Native reconstruction-owner integration, overlap/retransmission selection, VLAN/IPv6 reconstruction, trusted native catalog creation, durable attestation publication/recovery, native HyperROOT absorption, independent attack/quarantine authorization, full inherited store suite and real PCAP qualification. No GitHub Actions, live capture or network attack tests executed. All test packets synthetic. The identity envelope is historical evidence only.
