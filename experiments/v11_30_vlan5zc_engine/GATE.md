# VLAN.5zc — staged engine, qualification HOLD

Baseline main af9055daa5115dd074f5778109308d710dc085c9. Entire 36-file engine inventory read via GitHub connector, reported blob IDs match the pinned 5w manifest. Actual engine and monitor sources transformed with unique anchored replacements; 42 transformation operations including PCAPNG snaplen enforcement. This is an experimental tree, not production main. The complete engine has NOT been compiled or run.

Full reads only, one strict ingress verdict protected by existing slot lease, policy-gated history and incident authority, evidence-only fallback sharding, both tracks account all classes, L7 gated by full-flow permission. Existing ticket authority unchanged. Forensic default and live startup still HOLD; no payload skipping in this candidate. No durable forensic storage claim. Original capture source must remain immutable. Fragment paths remain quarantined. Old incomplete flags for malformed L2/IP retained. New bit 11 signals disagreement of class counts between ingress and either track.

Local component tests: GCC/Clang optimized and ASan/UBSan four builds of same corpus, 131072 frame instances and 262144 sequential lease-track visits. New conservation helper 102401 checks per build, total 409604, including same-total misclassification and integer-limit cases. These are isolated component results, not full-engine execution.

Direct Git checkout failed DNS; alternative cloud repository import rejected due exhausted credits. No GitHub Actions. Next run the complete staged engine locally, verify compiler warnings and sanitize, adapt 5w oracle to full-read semantics, run actual incident tickets and mixed policy tests, and preserve the HOLD on production until all gates pass.
