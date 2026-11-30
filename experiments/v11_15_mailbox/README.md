# HF-X NDR V11.15 — Bounded authenticated control mailbox + append-only evidence arena

**Qualification status:** OFFLINE IMPLEMENTATION PASS; **NO independently PROVEN real attack**. The mailbox is an in-process cold/admin API, **not** an external IPC transport or a live `AF_PACKET` control service. The append-only file is a HyperROOT-compatible **staging adapter**, not a working HyperROOT root or publication transaction.

## Design and invariants

```
NIC/PCAP capture pool   time-wheel sort pool   analysis pool
        |                       |                   |
        +---- local packet ID / monotonic stamp ----+
                              |
       AttackTargetPool: CANDIDATE + active incident epoch
                              |
        (detached, provisioned issuer: V11.13 + V11.14)
                              |
          signed 242-byte Ed25519 permit
                              |
    producer -> 64 preallocated CAS mailbox slots <- cold poller
                               |
        verify signature, TTL, run_nonce, target slot/generation,
            exact protected target, vector and incident epoch
                               |
             private append-only PREPARED record + fdatasync
                               |
                reverify/CAS proof on current incident
                               |
             private append-only FINAL record + fdatasync
                               |
        further HyperROOT root absorption NOT YET IMPLEMENTED
```

- No application scheduler, FIFO queue, global mutex, `mmap`, database, kernel-network sandbox replay or heap allocation in the packet path. Producers claim mailbox slots with C11 CAS; an explicit detached poller owns one slot and the file writer at a time.
- 64 independently addressable mailbox slots; no FIFO ordering guarantee. Saturation is reported; producers never wait for free slots. The test checks `atomic_is_lock_free` on the intended platform.
- The bridge public key is provisioned out of band by the future operator. The mail accepts a byte sequence but **only a correctly signed, unexpired, current incident-specific permit** can be admitted.
- A valid preflight is durably recorded BEFORE runtime proof promotion. A second durable outcome record records admission, replay, or a stale-incident race. If the second append fails, V11.15 conditionally revokes the proof stamp, marks the journal poisoned, and disables subsequent publication.
- V11.14 still needs an independently signed trusted runtime claim and independent V11.13 reviewer/service-impact qualification before issuing such a permit. The live PCAP engine still does **not** produce those claims or run the mailbox poller.
- No automatic blocking or mitigation. A transient proof stamp during failed final `fdatasync` is possible before conditional revocation; hard transactional mitigation is NOT qualified.
- External producer authentication, privileged IPC, production key custody, attack/service causality, live NIC loss accounting and HyperROOT persistent runtime integration remain HOLD.

## Evidence arena adapter

The adapter creates one private regular file, outside the web root, with `O_EXCL|O_APPEND|O_NOFOLLOW` and mode `0600`. The 64-byte boot record contains `HFXJ15`, version, fixed record size and a random 128-bit slab identifier. The rest comprises 256-byte append-only records with explicit network-byte-order fields, preparation/final state, packet-identity-derived target, incident epoch, permitted evidence SHA256 digests, sequence number and CRC32.

`fdatasync()` is required for every record, on the detached cold path. CRC32 detects accidental corruption but provides **no cryptographic tamper resistance**. The journal stores a signed-permit digest, **not** the complete detached permit: the original evidence bundle, independently signed certificate, runtime claim, signed permit and reviewer public-key registry must be preserved separately by the operator.

On restart, use `hfx_j_inspect` or the read-only Python inspector. **Do not reopen old slabs for writing.** A prepared record without a final outcome is HOLD, never re-applied; a partial record or CRC error is HOLD. Restart must create a *new* uniquely named slab with a fresh process `run_nonce`. There is deliberately no in-place repair, truncate, snapshot or resume of old proof state.

## Build and tests

Requirements: C11/POSIX threads, OpenSSL crypto development package, Python3 and Python `cryptography` for inherited proof tests.

```sh
make test                # 99 Python tests, C11 native & UBSan unit tests
make test_mailbox        # 64-slot CAS mailbox, replay, durability, expiry/recovery
make test_proof          # inherited independent V11.14 signed proof bridge
make all                 # hot packet engine: NO libcrypto/openssl linkage
python3 tools/inspect_evidence_arena.py /private/path/unique-slab.bin
```

The 15 private uploaded PCAP files and signing keys are **not included**. To reproduce the offline real corpus:

```sh
python3 tools/run_real_v11_13.py \
    --root /path/to/15-captures \
    --baseline /path/to/v11_2/capture_summary.csv \
    --output reports/real_corpus_15_v11_15.json
```

No new SYN/UDP detector, no new learned schema-9 model, and no new real attack ground truth are claimed. See `REPORT_V11_15.md` and `qualification/V11_15_CONTROL_CONTRACT.md`.
