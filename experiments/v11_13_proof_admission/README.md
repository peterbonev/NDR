# HF-X NDR V11.13 — Detached, independently attested attack-window qualification

**Status: implemented offline qualification gate; real-data candidate promotion HOLD; no automatic mitigation.**

V11.13 inherits the V11.12 C11 prototype: concurrent capture/sort/analysis pools, 64-second in-flight time wheel, independent 600-second statistical history, generation-safe attack-target index, bounded source observations, and candidate-specific header-only monitoring. **No application-level FIFO work queue, scheduler, mmap, or GitHub Actions** are added.

## What is new

- `tools/qualify_attack.py`: detached, fail-closed admission verifier; it cannot be called by packet traffic on the hot path.
- `tools/verify_packet_window.py`: independent **read-only** classic-PCAP decoder that checks source capture packet counts, wire bytes, TCP flags and the exact victim service/reflection port within a declared time interval. No OS packet replay or raw sockets.
- Two different trusted **reviewer principals**, each with an Ed25519 signature over the candidate, evidence and packet-aligned labels; plus an independent signed **impact** or controlled-experiment witness, bound to a separate supporting record.
- Trust keys must be provisioned **outside** the untrusted proof-bundle directory. A bundle cannot define its own trust anchors. This is necessary but not sufficient for real-world independent review.
- Conflicting BENIGN/UNKNOWN labels on the same target/time interval veto attack admission.
- Native scanner explicitly emits `proof_admission.live_bridge=NOT_WIRED` and `proven_attack_windows=0`. There is **no packet-path code capable of self-promoting a CANDIDATE**.
- `tools/qualification_inventory.py`: hashes the exact 15 user-uploaded captures and records aggregate candidate/HOLD status without assigning labels from filenames.

## Execute

```sh
make test

python3 tools/qualification_inventory.py \
  --report /path/to/ndr_v11_12/reports/real_corpus_15_v11_12.json \
  --pcaps /path/to/uploaded/pcaps \
  --output reports/qualification_inventory_v11_13.json

python3 tools/qualify_attack.py \
  --bundle /secure_case/bundle.json \
  --trust /trusted_config/trusted_public_keys.json \
  --out /secure_case/result.json
```

Python's `cryptography` package provides the Ed25519 verifier. No private signing keys are distributed, stored in the repository, or created by production code. Unit tests generate ephemeral fixture keys and tiny **synthetic** PCAPs, and explicitly do not demonstrate real attack truth.

See [qualification/SCHEMA.md](qualification/SCHEMA.md) for proof artifact format and limitations.

## Observed results

- 77 Python tests plus the native C11 and UBSan unit executables pass via `make test`.
- 15/15 uploaded PCAPs and 615,437 packet records reconcile through both V11.13 analysis tracks; 0 diagnostic slot drops.
- 11 *experimental* candidate episodes remain **HOLD** pending independent packet-aligned labels, two signed expert reviews and an independent service-health or controlled-attack attestation.
- 0 confirmed attackers, 0 proven real-world attack windows, 0 trained schema-9 SSM weights and 0 HyperROOT publications.

## Critical boundaries

1. `PROVEN_ATTACK` is an **operationally attested, single target/capture/interval assertion**, not mathematical proof, a verdict on each source IP, or evidence that the whole attack family is universally detectable. A successful synthetic fixture does not establish a real attack.
2. The verifier checks the signed chain and independently counts observable packet facts. Two reviewers and a third witness remain responsible for the truthfulness of the labels and service impact. **Who controls the trusted keys is the governance boundary.**
3. Captures stored as pcapng, PCAP with unsupported link types, or without sufficient packet headers will return HOLD. No silent fallback to hints/filenames. Standard PCAP timestamps are used; a live local-clock proof format needs a separately measured capture/ingest-time provenance contract.
4. Runtime alarm lifecycle remains candidate-gated and test-only. Signed proof is **NOT** yet installed into the C11 active monitor, so no mitigation or automatic source-list updates are allowed. The next stage is an authenticated, generation-tagged proof-ingestion bridge and service-health gate for live operation.
5. PCAPs are read as inert bytes. Never replay malware or packet payloads onto the kernel network stack. Live physical-NIC `AF_PACKET` remains reserved for local qualification.
