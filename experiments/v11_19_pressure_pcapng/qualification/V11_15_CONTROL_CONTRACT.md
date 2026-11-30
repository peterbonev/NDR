# V11.15 cold mailbox and evidence-arena contract

## Authorization sequence

1. Independently validate the V11.13 reviewed and service-impact-attested evidence bundle.
2. Validate V11.14 privileged runtime claim for an active `run_nonce`, target slot, target generation, G01/G02/G04 vector and incident epoch.
3. An independent issuer signs a 242-byte HFXP14 Ed25519 permit with TTL ≤300 seconds.
4. A trusted cold-path producer calls `hfx_mb_submit()` on a preallocated 64-slot pool; this operation **does not authenticate the producer** (external transport authentication remains unimplemented).
5. A single cold/admin poller explicitly calls `hfx_mb_poll_one_at()`. It checks V11.14 permit signature, TTL, exact target identity, current generation, run nonce and incident epoch via `hfx_proof_check_at()`.
6. The evidence adapter appends and `fdatasync()`s a PREPARED/INTENT record before the runtime CAS can be attempted.
7. The permit is verified again during `hfx_proof_apply_at()`; a racing recovery or slot reuse is rejected.
8. The adapter appends an outcome record. If the final append fails after a promotion, it conditionally revokes the stamp and marks the journal poisoned. A race may briefly expose the stamp: no automated mitigation is authorized.
9. On restart do not reapply any stored permit. Inspect the old file read-only, record HOLD on torn/corrupt tails or unfinished intents; use a new unique slab file for new records.

## Binary slab layout (private file)

**Boot (64 B):** `[0..7] HFXJ15\0\1`, `[8..11] boot_len=64`, `[12..15] record_len=256`, `[16..31] random slab id`, `[32..59] reserved`, `[60..63] CRC32(0..59)`.

**Record (256 B):** `[0..7] HFXR15\0\1`, `[8] type (1 prepared,2 outcome)`, `[9] G01/G02/G04 bit`, `[12..31] slot(4),generation(8),incident epoch(8)`, `[32..47] runtime nonce`, `[48..55] local publication UTC ns`, `[56..151] candidate/certificate/capture SHA256`, `[152..167] protected target IP`, `[168..170] version/proto/target kind`, `[171..172] service port`, `[176..207] SHA256(signed 242-byte permit)`, `[208..211] HfxProofResult code`, `[212..219] monotonically increasing sequence`, `[252..255] CRC32(0..251)`. Other bytes reserved zero.

Pairs must share the permit SHA256. A trailing prepared record is not a successful admission. The on-disk CRC is *structural error detection*, not an authenticated chain, irreversible proof, HyperROOT object or completed root absorption.

## Out of scope / production HOLD

- External authenticated control IPC, runtime attested-claim signing, privileged credential/key lifecycle and true 24/7 service qualification.
- HyperROOT real slab writer/boot registration and absorption into predefined roots. This format is only a detached evidence staging adapter for that future integration.
- NIC AF_PACKET qualification; live packet-loss accounting; independently verified malicious/benign windows; signed real service-impact evidence.
- Any autonomous mitigation, policy enforcement or schema-9 SSM training on candidate alarms.
