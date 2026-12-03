# V11.30-VLAN.3 — offline engine qualification checkpoint

Parent 9c4af62dd2012c45370637d8933455c0140f29cb. Status:
PINNED_INVENTORY_PASS / DECODER_COMPONENT_PASS / FULL_ENGINE_BUILD_HOLD /
FULL_ENGINE_REPLAY_HOLD / FORENSIC_JOURNAL_HOLD.

Verified all 20 original manifest entries against GitHub's main tree metadata.
Reapplied the 46 original engine replacements and 7 new unique edits to the exact
historical source (base Git blob 503a75e3a9ad62e4865f77a38cf2d94ad2955d53).
New expected engine blob e23e8861772f757214e9e512ff4daa08bf89cf58.
Original overlay and historical source unchanged.

Defect: the original IPv6 decode could return false after setting ip_version
and addresses. Host history and generic L7 flows use IP version as an admission
condition, so a failed decode could still publish a partial network identity.
The new wrapper clears endpoint/protocol/fragment/port fields on false, retaining
the observed VLAN metadata. Successful parsing and original bytes are unchanged.
All ingress/peek calls go through the wrapper. Separate rejected_ip counter for
failed network decode after successful L2 classification; nonzero denies
COMPLETE and exit zero. NON_IP is not an IP-decode rejection. This does not claim
all IPv6 extension chains, missing transport headers or capture loss are solved.

Local component tests actually executed in strict C11 with -O2, UBSan, and
ASan/UBSan. Exact VLAN header blob 91aba73c08d6a36a3b91136eb0ff1588bb585bb3.
Exact extracted decoder function text SHA1 f901ed19f80db817479260b4c89d7d7995718578,
verified against the transformed connector source. Extract-only harness has a
minimal PacketRecord and auxiliary type, not the complete engine.
Each build reproduced 40 original partial IPv6 extension failures and checked
all 40 were quarantined, plus five successful extension cases and invalid
extension length, EtherType mismatch, non-IP, invalid aux, and immutable bytes.
Test blob 5cac2d4eaa8d94d49a75e6585bc6bc3f5dbe905d.

Full-engine native/sanitizer compilation and all full-engine replay assertions
remain UNEXECUTED. Direct git DNS failed in compiler sandbox; direct codeload
and raw GitHub retrieval unavailable; ProductOS execution credits exhausted.
New build driver materializes 30 exact pinned source/test inputs, builds five
unit suites plus full engine per configuration, then invokes prior replay and
24 added malformed/mixed PCAP/PCAPNG replay cases (3 builds x 2 reference modes x
2 formats x 2 fixture modes). New counter and whole-engine reporting integration
are source-level changes pending actual compile and replay.

Run from repository root on Linux:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_vlan3.sh . /tmp/ndr-vlan3-build
```

No GitHub Actions. No live sockets, deployment, or traffic transmission.
Default forensic still HOLD; FAST explicit only. Do not move to VLAN.4 or
original C/D/E roadmap until full-engine build and replay pass.
