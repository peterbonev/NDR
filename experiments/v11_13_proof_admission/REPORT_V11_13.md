# HF-X NDR V11.13 — Offline attack-evidence admission report

## Scope

Baseline V11.12: 15 real uploaded PCAPs, 615,437 packet records, 11 experimental candidate alarm episodes, and a generation-pinned target/source evidence index. All candidates were unqualified. V11.13 implements a **detached independent-attestation gate** rather than treating dataset names or high packet rates as proof.

## Verified in this run

- Native C11 runtime and UBSan tests pass; 77 Python unit/integration tests pass.
- Reprocessed **all 15 uploaded files** with the inherited C11 worker pools; both sort tracks accounted for **615,437** records with zero diagnostic drops.
- `proof_admission.live_bridge` reports `NOT_WIRED`; no active target may be promoted by the ingest path.
- SHA-256 digest calculated for all original 15 uploaded files, including compressed CAIDA captures, in the separate inventory.
- 11 candidate episodes persist; zero attack windows promoted on the real corpus. No independent packet-aligned label sheets, signed reviewer attestations or external service-health provenance were supplied.
- Synthetic fixture: two *different trusted* reviewer principals and an independent impact signer, bound to the exact capture hash, signed label digest and independently rechecked packet facts, can produce a **specific synthetic** `PROVEN_ATTACK` certificate. Multiple fail-closed tampering/missing-evidence tests pass.

## Security boundaries

The current positive qualification test uses a programmatically constructed, benign test PCAP with artificial signed labels. It **does not demonstrate a real attack**. The verifier checks logical/cryptographic integrity under an externally trusted key policy; it cannot establish that reviewers are truly independent or that supporting telemetry originated from the claimed sensor. Production needs governed key custody, logging of reviewer decisions and audited service-impact provenance.

This qualification gate is **offline, detached and not installed** into the C11 alarm activation path. It must not be used to enable autonomous blocking, mark a source IP as malicious, change source caching, publish to HyperROOT, or train schema-9 SSM.

## Next

Build an authenticated proof-ingestion bridge carrying `(candidate_id, target_key, target_generation, verified_certificate_digest)` to a bounded runtime slot. Reject stale target generations and expired proof intervals. Keep capture workers independent of offline verification. Physical-NIC AF_PACKET qualification and independent real-world labeled controls remain separate gates.
