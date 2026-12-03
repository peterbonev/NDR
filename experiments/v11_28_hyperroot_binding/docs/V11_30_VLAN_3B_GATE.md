# V11.30-VLAN.3b — completion/loss accounting hardening

Parent 7affab3e13ccdcca0a51f1eb8b4defc6be8ae484. Status: COMPLETION_PREDICATE_COMPONENT_PASS /
ENGINE_INTEGRATION_SOURCE_PREPARED / FULL_ENGINE_BUILD_HOLD /
FULL_ENGINE_REPLAY_HOLD / FORENSIC_HOLD.

VLAN.3 can emit JSON status COMPLETE before discovering packet pool drops or
analysis count mismatch at its exit-code gate. Known kernel loss did not
affect the gate. The new post-join snapshot makes JSON status and exit status
share one predicate. It also checks immediate versus both tracks for count and
wire bytes, plus equality of their existing noncryptographic sequence XOR.
No per-packet hashing or allocation added; XOR equality is not a proof of
integrity, capture completeness or absence of packet duplication. Known
kernel drops deny COMPLETE. Live PACKET_STATISTICS failure/short response
is treated as capture failure; physical live verification is deferred.

Mask: 1 capture errors; 2 clocks; 4 pool drops; 8 kernel drops; 16 retirement;
32 rejected L2; 64 rejected IP; 128 count mismatch; 256 byte mismatch;
512 track XOR mismatch. Zero means no listed completion failures. It does
not certify L7 coverage, forensic durability, or real capture completeness.

Actual local tests: strict C11 with -O2, UBSan, ASan/UBSan all PASS, each with
1024 exhaustive fault masks and 9 boundary/accounting cases. Total 3072 mask
cases and 27 boundary cases. Exact tested header Git blob
71f30ac0779d366f54e5834359bee300c527bbe3 and test
9f1d1ea60ca06cdbe74c4204e7050b38a7d8c7f3.
Source transformation anchor and historical blob verification performed
against exact connector source: previous engine e23e8861772f757214e9e512ff4daa08bf89cf58,
new engine cfc928e0af668df85d21710afcdc04df792ee9c4. Six additional unique edits.
Full build driver prepared for 32 pinned source/test inputs, six unit suites
and prior replay gates plus 24 extra completion-mask integration cases.

Full engine compile/replay not executed. Compiler sandbox GitHub DNS fails;
codeload archive unavailable via web and container transfer; prior Library
archive raw materialization denied. No GitHub Actions, no traffic transmission.
Run locally:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_vlan3b.sh . /tmp/ndr-vlan3b-build
```
Default forensic still HOLD; explicit fast only; old source and manifests
unchanged. Do not advance to VLAN.4 until full engine compile/replay passes.
