# HF-X NDR V11.14 — Evidence-controlled bridge qualification

Date: 2026-11-30. Scope: synthetic permit admission, live-hot-path noninterference, offline regression with the same 15 uploaded captures.

## Completed

- V11.13 packet-fact reinspection + signed independent reviews remains a required prerequisite to permit issuance. A bare certificate JSON is never sufficient.
- Added detached runtime-claim Ed25519 verification, independent bridge signer, exact binary grant and a five-minute maximum signed validity window.
- Introduced fresh per-process kernel-random run nonce, per-vector atomic incident epoch/active state, single-incident qualification stamps and stale-generation/restart/recovery/replay rejection.
- Added `src/ndr_proof_bridge.h` for separate control-worker integration. OpenSSL is required **only for this detached module**. The live C11 packet engine retains its no-crypto hot path.
- Added cross-language issuance: synthetic V11.13 attested bundle → Python issuer → C Ed25519 verification → atomic incident qualification. No production attestation keys or binary receipts are shipped.

## Test evidence

- **89/89 Python regression tests PASS** (77 inherited from V11.13 plus 12 additional V11.14 tests).
- Native proof-bridge test PASS; UBSan proof-bridge test PASS.
- 30 repeated concurrent stress executions of independent proof worker(s) with 4 packet update workers PASS; exactly one permit accepted per active synthetic incident.
- Negative tests cover invalid signature, modified byte fields, wrong public key, replay, stale run nonce, expired permit, recovery, new incident epoch, conflicting runtime target, unsupported TTL, tampered V11.13 source labels, runtime/bridge same key, and claim-signature forgery.
- All **15 real PCAPs** reconciled with previous results: **615,437 packets**, **11 experimental candidate episodes**, both analysis tracks complete and zero diagnostic pool drops. **0 real PROVEN_ATTACK promotions** and no source IP automatically attributed as an attacker.

## Key limitation and security boundary

The V11.14 bridge is a **detached install API**, not a running privileged control channel. The actual runtime must still emit authenticated candidate-to-capture claims and deliver verified permits to a dedicated control worker. No implementation here automatically binds an offline PCAP certificate to a live incident. Tests create temporary signing keys for a **synthetic fixture only**.

Provisioning the bridge signing key, runtime identity public key, separate review and telemetry trust anchors, credential isolation and audit provenance remains an operational requirement. As in V11.13, third-party filenames are not packet-aligned labels.

The C target slots retain per-vector qualification epochs while active, but there is no append-only HyperROOT event publication, persistent certificate ledger, autonomous blocking or qualified schema-9 SSM training. Live AF_PACKET and CPU throughput remain unverified in this environment.

## Recommended next stage

V11.15: create an authenticated, lock-free **cold control-mailbox pool** to install checked permits without polling the packet hot path; bind runtime-issued candidate and capture IDs to signed proof requests; add append-only (not yet implemented) HyperROOT proof-event publication and rollback handling. Run sustained physical-NIC stress locally. Only then consider any true live `PROVEN_ATTACK` status.
