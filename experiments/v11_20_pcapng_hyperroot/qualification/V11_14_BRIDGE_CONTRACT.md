# V11.14 authenticated bridge contract

The V11.13 certificate is an offline, immutable, specific-capture-and-interval qualification. It is *not* an authorization to mark unrelated live traffic malicious.

To request installation, an external privileged runtime-provenance component must sign `runtime.claim.v1` after binding a candidate and capture hash to a unique, currently active target generation and incident epoch. The independent issuer rechecks the full V11.13 bundle; revalidates runtime identity signature and semantic match; then signs a short-lived, fixed binary permit using a separate bridge key.

The admin C11 verifier accepts only authenticated permits for the exact run nonce, target slot/generation/key, vector and current active episode. The per-vector active/epoch pair is one atomic word so a new episode cannot momentarily reuse an earlier proof epoch. Expiry is checked using local UTC in the production wrapper. Testing may inject a simulated clock into `hfx_proof_apply_at`, which must not be exposed as an untrusted production API.

The live runtime does not currently have a privileged runtime-claim signer or an authenticated permit-delivery transport. No delivered permit is automatically processed by the current CLI. `PROVEN_ATTACK` is never inferred from packet rate, target lookup, source identity or a standalone signed claim.

Persistent audit storage and HyperROOT absorption are not implemented. No private signing keys, endpoint-bearing runtime claims, or proof permits may be committed to the public repository.
