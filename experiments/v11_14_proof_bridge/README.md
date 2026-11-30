# HF-X NDR V11.14 — Detached authenticated proof-admission bridge

**Status: synthetic qualification and offline 15-capture regression PASS; live control-plane delivery NOT WIRED.**

This increment builds a secure *cold-path interface* from independently requalified V11.13 evidence to a generation-bound C11 attack-target incident. It does **not** make filenames, packet rate, source IP, or the preexisting 11 experimental candidate alarms into proven attacks.

## Separation of duties

1. `tools/qualify_attack.py` (V11.13, unchanged) independently recalculates classic-PCAP facts and verifies two independent Ed25519 reviewer attestations plus an independent signed support witness against an out-of-band public-key registry.
2. A separate runtime identity signs a `hfx.ndr.runtime.claim.v1` record binding the incident's **random run nonce, target slot/generation, per-vector incident epoch, exact protected target, vector, candidate SHA-256, capture SHA-256, and candidate ID**. This implementation verifies claims; it does **not yet supply the privileged live runtime-claim signer**.
3. `tools/issue_proof_permit.py` redoes step 1 (it never trusts a bare certificate JSON), verifies step 2 using a separately provisioned runtime identity public key, and uses an external bridge private key to sign a **242-byte canonical binary permit** valid for at most 300 seconds.
4. `src/ndr_proof_bridge.h` (cold/admin C11 API, linked separately with OpenSSL EVP Ed25519) checks permit signature, current UTC validity, run nonce, exact target, slot/generation, active vector and current incident epoch. A C11 atomic compare-and-swap permits exactly one promotion per episode. Recovery immediately invalidates that evidence status, as does a new episode or recycled target generation.
5. The packet engine's `src/ndr_attack_index.h` now maintains per-vector authoritative **atomic active+epoch state**. The preexisting live file-driven pipeline does not load external permits; there is no control-worker transport, no HyperROOT persistence, no automated mitigation, and no schema-9 SSM training.

The hot path still uses independent capture/sort/analysis worker pools and lock-free atomic target/source state. No packet replay, database, `mmap`, scheduler, or GitHub Actions.

## Build and verification

On Linux, C11/POSIX threads, OpenSSL development headers/library, Python 3 and Python `cryptography`:

```sh
make test            # all inherited tests, plus native/UBSan cold-path checks
make test_proof      # dedicated normal and UBSan proof-bridge units
python3 -m unittest tests/test_proof_bridge_v1114.py -v
```

Real PCAPs are **not included** in the public package. To reproduce the 15-capture accounting run when they are already available locally:

```sh
python3 tools/run_real_v11_13.py \
  --root /path/to/pcaps \
  --baseline /path/to/v11_2/capture_summary.csv \
  --output reports/real_corpus_15_v11_14.json
```

## Runtime claim (external privileged issuer; schema only)

```json
{
  "schema":"hfx.ndr.runtime.claim.v1",
  "run_nonce_hex":"<32 lowercase hex characters; fresh secure random each run>",
  "target_slot":123,"target_generation":2,"incident_epoch":3,
  "candidate_id":"<exact id from qualified candidate>",
  "candidate_sha256":"<64 lowercase hex characters>",
  "capture_sha256":"<64 lowercase hex characters>",
  "target":{"ip_version":4,"ip":"192.0.2.10","protocol":6,"kind":"service","port":25565},
  "vector":"G02",
  "signature_hex":"<Ed25519 signature over canonical JSON without this field>"
}
```

The claim MUST be signed by an independently provisioned runtime identity. It is not created by this release. The issuer must require true audit provenance for the capture/candidate binding, not trust self-asserted JSON content. Passing caller-chosen public keys or private keys into an unprotected service would defeat the authorization boundary.

## Detached permit issuer (NO private keys in repository)

```sh
python3 tools/issue_proof_permit.py \
  --bundle /secure/evidence/bundle.json \
  --trust /secure/trust/independent_reviewers.json \
  --runtime-claim /secure/runtime/attested_claim.json \
  --runtime-public-key-hex "<PINNED_RUNTIME_IDENTITY_PUBLIC_KEY>" \
  --bridge-private-key /secure/keys/bridge_32_byte_raw_ed25519 \
  --ttl-seconds 60 \
  --out /secure/mailbox/proof_permit.bin
```

Only a production-authenticated control worker should call the `hfx_proof_apply(...)` C API. The parser does **not** execute from the capture/sort/analysis paths. It currently has no production mailbox/transport connected.

## Binary wire contract (242 bytes total)

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 8 | Magic `HFXP14\\0\\x01` |
| 8 | 16 | Random per-process run nonce |
| 24 | 4 | Target slot, big-endian |
| 28 | 8 | Target generation |
| 36 | 8 | Per-vector incident epoch |
| 44 | 1 | G01=1, G02=2, G04=4 |
| 45–47 | 3 | IP version, IP protocol, target kind |
| 48 | 2 | Target port |
| 50 | 16 | Target IP (IPv4 padded right with zeros) |
| 66 | 8 | UNIX issuance time, nanoseconds |
| 74 | 8 | UNIX expiry time, nanoseconds |
| 82 | 32 | Qualified candidate SHA-256 |
| 114 | 32 | V11.13 certificate SHA-256 |
| 146 | 32 | Qualified capture SHA-256 |
| 178 | 64 | Ed25519 signature over bytes 0–177 |

**Important limitation:** the binary permit is an authorization assertion from the trusted bridge, not proof by itself. A separate signed runtime claim must correspond to the same actual incident. The release intentionally does not generate that claim from the real capture engine, so no real incident is automatically promoted.

See `REPORT_V11_14.md` and `qualification/SCHEMA.md` for the older V11.13 trust contract.
