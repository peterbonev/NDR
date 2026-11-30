# V11.13 qualification evidence contract

The detached verifier implements **operational qualification of a specific episode**, distinct from detector accuracy, source attribution and persistent attack-pattern learning. No real uploaded sample is yet independently attested.

## Bundle inventory

`bundle.json` must contain:

```json
{
  "schema": "hfx.ndr.qualification.bundle.v1",
  "capture_file": "trace.pcap",
  "candidate_file": "candidate.json",
  "evidence_file": "facts.json",
  "label_file": "labels.json",
  "reviews": ["review-alice.json", "review-bob.json"],
  "independent_support_file": "service-metrics.json",
  "impact_file": "impact-witness.json"
}
```

All referenced files are relative to the bundle directory and may not escape it through symlinks. `--trust /trusted_config/trusted_public_keys.json` is **separate and out-of-band**. The trust file has schema `hfx.ndr.trusted_keys.v1`, with `keys[]` entries of `key_id`, `principal_id`, `role` (`reviewer` or `impact`) and `public_key_hex` (32-byte Ed25519 public key, lowercase hex). **Never commit private keys.**

## Candidate / packet facts

A candidate has schema `hfx.ndr.candidate.v1`, `candidate_id` (stable within the bundle), `capture_sha256`, `evidence_sha256`, `label_sha256`, `vector` (G01/G02/G04), `timestamp_basis="capture_event_ns"`, `start_ns`, `end_ns`, and an exact target object:

```json
{"ip_version":4,"ip":"192.0.2.10","protocol":6,"kind":"service","port":25565}
```

Target kind is `service` (victim destination TCP/UDP port), `reflection` (responder **source** service port), or `protocol` (non-TCP/UDP or packets without usable ports). `ip` is the victim destination address. Literal `192.0.2.10` is an example, not a real victim. G02 requires TCP, and G04 requires a reflection channel. A candidate's duration must be positive.

The `facts.json` evidence object has schema `hfx.ndr.evidence.v1`, and repeats `candidate_id`, `capture_sha256`, `vector`, `target`, `start_ns`, `end_ns`. Its `counts` provides `packets`, `wire_bytes`, and optionally `tcp_syn`, `tcp_synack`, `tcp_rst`, `response_packets`. The independent classic-PCAP verifier recalculates those values from actual packets and fails closed on any mismatch. G02 also requires at least one observed SYN; G04 requires a response-channel packet.

Packet evidence and protected-service traffic statistics are **not alone** evidence of malicious intent or service disruption.

## Labels, reviewers and third witness

`labels.json` has schema `hfx.ndr.labels.v1`, `capture_sha256`, and an array `windows[]` of `vector`, `target`, `start_ns`, `end_ns`, `label`. A matching `ATTACK` window must fully cover the candidate. Any overlapping `BENIGN` or `UNKNOWN` window for the same target/vector vetoes admission. Source filenames and publisher text are not labels.

Each `hfx.ndr.review.v1` record contains `key_id`, `principal_id`, `method="independent_packet_review"`, `verdict="ATTACK_CONFIRMED"`, and `candidate_sha256`, `evidence_sha256`, `label_sha256`. Distinct trusted reviewer **principals**, not merely distinct signing keys, are required.

`hfx.ndr.independent_support.v1` contains `source`, `observation`, `observation_id`, `start_ns`, and `end_ns`. The impact witness (`hfx.ndr.impact.v1`) repeats the three attested SHA-256 digests, `key_id`, `principal_id`, `support_sha256`, `source`, `observation`, `start_ns`, `end_ns`. Valid supported cases:

- `source="service_telemetry"`, `observation="SERVICE_DEGRADATION"`;
- `source="controlled_experiment"`, `observation="CONTROLLED_ATTACK"`.

The independent support interval must overlap the candidate interval; its exact content hash is signed by a trusted **impact principal separate from the reviewers**. These sources require independent human and service/operator validation. An event merely containing the words `SERVICE_DEGRADATION` is not proof without trusted signers and trustworthy telemetry provenance.

## Signature normalization

For every review and impact witness, remove only `signature_hex`, then serialize the complete remaining JSON object as sorted ASCII keys and compact separators (Python `json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')`). Ed25519 signs/verifies that canonical byte string. `signature_hex` must be 64 raw signature bytes (128 lowercase hex characters). A signed body cannot be edited without invalidating the signature.

The certificate emitted by `qualify_attack.py` is derived output, **not an authorization token for the live C11 hot path**. It records source capture hashes, signer key IDs, the target-specific candidate ID, vector, interval and a certificate checksum. Production installation requires an authenticated proof-delivery bridge, independent key custody and generation-bound target state validation.

## Fail-closed states

`PROVEN_ATTACK` is produced only if all file digests, packet facts, labels, two independent reviewer signatures and one independent impact/control witness pass. Any missing, unsupported, contradictory, stale or mismatched evidence returns `HOLD` with a machine-readable reason. A qualified **incident** does not label network source addresses as attackers or enable mitigation, HyperROOT writes or SSM training.

No automatically generated trust registry, reviewer private key, service-health measurement or packet-aligned label is shipped with V11.13. The 15 uploaded PCAPs remain in HOLD status.
