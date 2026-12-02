# NDR V11.30A — autonomous NDR and optional forensic mode

Date: 2026-12-02. Parent NDR a8d9576c6798e38b1bad312d54c8e449c21872b0.
Status: MODE_POLICY_COMPONENT_PASS / OVERLAY_ANCHOR_VERIFICATION_PASS / ENGINE_BUILD_AND_REPLAY_HOLD / FORENSIC_CAPTURE_HOLD / AUTONOMOUS_HYPERROOT_PUBLICATION_HOLD.

## Authoritative mode contract

Normal NDR (OFF) is the default. Detection and alarms are operational decisions from deterministic signals, statistics and contextual models. A signature, reviewer certificate or proof permit is not a detection input. Candidate alarms remain candidates; the local rule qualification property must come from independently labeled development validation, not from signature presence. Existing pattern qualification remains unchanged. Normal observation and candidate pattern persistence must eventually use a separate operational root; a candidate must not automatically become a validated attack pattern. The old signed publisher is preserved for a separate forensic root and historical regression, not silently weakened or bypassed.

ON is an explicitly selected forensic extension, not legal authorization. In both modes original bytes and original source timestamps are never modified. Receive timestamps and other enrichment are separate fields; sorting uses references; any reassembly, normalization or authorized decryption uses separate derived storage. ON may use header-only ANALYSIS after a detection but must still acquire and preserve every available original frame byte, including during attacks. No rewriting checksums, timestamps, headers or payloads. Captured length, original wire length, source/interface/section identifiers, timestamp provenance and capture loss are retained separately. Hardware/source truncation and unavailable bytes are reported, never invented or marked complete. Original timestamp zero is a valid timestamp if present, not a missing-time sentinel.

Forensic persistence and sealing must never gate detection or block acquisition. Evidence admission must be independently nonblocking with an explicit integrity failure on saturation, drop, partial source or storage failure. Incomplete evidence must not be certified complete; preserve all bytes actually captured. Raw buffers cannot be recycled before all consumers release references and forensic durable commit succeeds (or the failed interval is explicitly recorded and incomplete). Future retention and deletion are policy-controlled, no silent overwrite during retention.

Future runtime ON/OFF requires an atomic mode epoch, packet-specific mode assignment before acquisition, complete frames at the ON boundary, a linearizable cutoff per ingress worker and draining pre-cutoff forensic references on OFF. No retroactive certification of OFF packets. No restart intended, not yet implemented. Separate operational and evidence-integrity alarms. No live traffic transmission, scheduler, queues, DB, mmap or GitHub Actions.

## Implemented and tested component

src/ndr_mode_policy.h is pure C11: startup selection, duplicate/invalid flag denial, legacy authority guard in OFF, unavailable forensic ON rejection, independent operational decision/acquisition/preservation flags, read-only raw frame view and separate integrity status. Cold evidence completeness requires ON, no integrity flags, durable commit and segment sealing. A const pointer is an API contract, not proof of actual buffer immutability. Raw storage and lifetime enforcement are not implemented here.

Actual local GCC 14.2.0 executions: native optimized, UBSan, ASan+UBSan, all 3 passed. Every run checks eight combinations of mode, monitor alarm and local rule qualification, plus 65,536 synthetic byte-array/frame policy decisions: 32,768 identical alarm decisions per mode, 21,845 deliberately incomplete forensic views held, no input byte changes. The counts measure policy invariance only, not detection accuracy, network capture, throughput, storage or real-world forensic integrity. Actual source, unit test and execution log Git blob hashes verified against local git hash-object.

## Engine overlay

The historical O engine and P/Q/R.2 files remain unchanged in place. V11.30A overlays ten exact unique substitutions on the pinned original engine. SHA-1 Git blob verification of original and transformed source, all 10 anchors matched through the GitHub connector. This verifies transformation applicability, not C compilation. New build materializes 20 exact O manifest inputs plus the new policy header into a separate directory. A normal build does not link libcrypto. An optional control-linked negative-only build exercises the guard; its legacy socket paths are rejected before initialization. Historical forensic code remains available in historical builds, not a qualified ON mode.

The overlay adds --forensic-mode off|on, rejects duplicate modes, makes the multi-signal candidate monitor the default unless an explicit nonzero experimental rate-only test threshold is selected, and reports operational alarms separately from proof admission. It uses policy decisions at classic-PCAP, PCAPNG and live acquisition selection points. Existing analysis/capture behavior remains in OFF; PCAPNG already fetches whole blocks. Legacy authority arguments are denied in OFF in the control-linked variant. ON deliberately fails startup because immutable full-frame preservation and the durable sink are not qualified. Do not remove that guard merely to activate signing. Existing code still has normal-mode prefix/skip paths, including live prefix acquisition when L7 memory is not enabled; none is evidence-qualified. The legacy monitor currently uses candidate alarms to enter its header-statistics mode. No new attack accuracy claim, L7 redesign or native unsigned HyperROOT write is made in A.

Actual full engine build and replay were NOT run: the complete pinned source archive was not available locally, direct GitHub DNS and archive download failed, and previous ProductOS execution credits were exhausted. Integration scripts are prepared, not executed. The default candidate gate behavior and new output schema are explicit design choices for the new A variant only.

## Pending local gate

From experiments/v11_28_hyperroot_binding in a complete trusted Linux checkout:

```sh
sh tools/build_engine_v1130a.sh . /tmp/ndr-1130a-build
python3 tools/test_engine_mode_v1130a.py --build /tmp/ndr-1130a-build
```

The test expects default OFF and explicit OFF to give identical alarm/header statistics for 64 synthetic UDP records without any permit, original PCAP SHA-256 unchanged, four configuration denials per mode, and no authority socket created by a control-linked OFF invocation. These are assertions, not measured engine results.

## Next stages

B: bounded lock-free immutable raw-frame forensic pool, generation-stamped references, full capture acquisition for ON before analysis (including non-IP/invalid and truncated frames), nonblocking publication to a cold evidence consumer, explicit loss/degradation and retention rules. Native source/capture metadata fidelity and kernel/offload limitations must be documented. Verify byte identity, concurrent references, saturation, storage failure, and no detection interruption. Never implement ON as a switch that only changes crypto.

C: runtime atomic mode epoch with boundary/drain qualification, no retroactive evidence.
D: separate native operational observation/pattern root and forensic evidence root; retain historical signed publication; no reviewer signature in ordinary detection or observation persistence.
E: full dual-mode offline integration and regression, then physical NIC and real corpus qualification separately.

Do not label either unexecuted engine integration or forensic ON as PASS.
