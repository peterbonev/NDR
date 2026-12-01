# HF-X NDR V11.22 frozen integration contract

## Packet and session boundary

The existing two sorting tracks and the L7 per-shard state own the TCP sequence-space truth. The classification sequence is:

1. Capture metadata and immutable frame reference, with local ingestion time and original capture time maintained separately.
2. Sort and analyze in concurrent preallocated pools. Canonicalize bidirectional tuple, allocate a bounded TCP incarnation after payload arrives, and validate TCP overlap/retransmission.
3. Feed contiguous TCP bytes into exactly one application parser per incarnation: HTTP/1.x or TLS record metadata. A first byte of 0x16 (handshake) or 0x17 (midstream opaque application data) selects TLS. Unsupported or incomplete data remain HOLD; no attack adjudication from a magic byte.
4. TLS record header: five bytes; record type 20–23, legacy record version 0x03xx, bounded record length. Handshake 4-byte header and up to 4,096 buffered body bytes; body may span TCP segments and TLS records. ClientHello and ServerHello parsing validates internal vector/extension lengths before consuming them.
5. TLS 1.3 `supported_versions`, SNI, ALPN and ECH extension indicators are observational only. Noncryptographic hashes are convenient equivalence hints, not secure identifiers, not anonymity, and not authorization.
6. Application ciphertext remains opaque; count observed record payload bytes only. If a record does not finish, do not claim it as a complete record. Any gap, ambiguous overlap, truncated capture or unavailable frame reference must not produce falsely complete L7 messages.
7. Under alarm-scoped header-only mode, skip L7 payload processing and preserve packet-header and service-duration accounting. Proof admission remains detached from the packet path.

## HyperROOT interface

Three independent signed evidence roots are G01, G02 and G04. The cold read-only API uses `RootID = 0x4e440101 / 0x4e440102 / 0x4e440104`, with `NodeID = (RootID << 32) | ordinal`. `record_offset = 128 + (ordinal-1)*640` identifies immutable bytes in an NDR root file. A descriptor contains `immutable=1`, `historical_only=1`, the verified source evidence digest and the source node ID. A failed signature/digest/lock check returns HOLD and zeroes the output descriptor. These offsets are **not HRArena pointers**, and historical proofs do not reauthorize a live incident.

No connection to HyperROOT's general ML inference/source admission has been implemented in this stage. No imported evidence is injected into model attention or allowed to promote `CANDIDATE` into `PROVEN_ATTACK`.

## Tests

`make test` from the NDR directory, `make -f Makefile.standalone test-ndr-evidence` from the HyperROOT overlay, and `python3 tools/qualify_v11_22.py --hyperroot-module ../hyperroot` perform the offline gate. No GitHub Actions or GitHub compilation.
