# V11.30-VLAN.2 — forensic VLAN evidence extension component

2026-12-02. Parent e5ab748bf901dd566b4744679adc7759c3f017aa.
Status: EVIDENCE_CODEC_COMPONENT_PASS / JOURNAL_BINDING_HOLD / FULL_ENGINE_REPLAY_HOLD / VLAN_FULL_SUPPORT_HOLD.

Added a portable 80-byte big-endian metadata extension with magic VLAN and version 1. It records parse status, ordered TPID/TCI and tag origin, domain count, source/section/interface, observation namespace, DLT, captured/wire/available lengths, normalized auxiliary observation and actual L3 offset/EtherType. Auxiliary states distinguish offline, confirmed no stripped tag, stripped known/unknown TPID and invalid metadata. Invalid metadata is recorded as HOLD, never untagged. No byte reinsertion, no allocation, no crypto or I/O. Output is a separate buffer. Fast path must not invoke this forensic extension. Native ingress ABI v1 and journal v1 remain untouched.

Canonical reparse checks the full extension against independently supplied expected provenance and original bytes. This is consistency checking, not cryptographic integrity; changes outside the VLAN metadata may not be detected. The enclosing future journal must authenticate original bytes, metadata, provenance and lengths together, account for missing/ambiguous auxiliary records (including raw ancillary observations where available), and qualify recovery, loss/overflow and complete intervals. The extension records only normalized auxiliary fields, not complete ancillary bytes. No forensic readiness or persistent topology identity is claimed.

Actual local tests using exact ndr_vlan.h blob 91aba73c08d6a36a3b91136eb0ff1588bb585bb3:
- Native strict C11 -O2: PASS
- UBSan: PASS
- ASan/UBSan: PASS
- Per build: 640 single-bit mutations rejected, 80 short extension lengths rejected, 64 available frame prefixes round-tripped, provenance and tag changes rejected, five auxiliary states, reserved VID, VID0, unknown TPID and frame immutability checked.
- Tested blobs: header 65cbcc04ff25082f6e39e5b55fbc1802c6672567; test 2cc4ace0b262ad26a4cd6205cd0fdedf53395d7f.

Run locally in this directory:
```sh
cc -std=c11 -Wall -Wextra -Werror -pedantic -O2 tests/vlan_evidence_unit.c -o /tmp/vlan_evidence_unit
/tmp/vlan_evidence_unit
```

Full-engine replay remains blocked in this runtime: direct GitHub DNS and codeload unavailable; older Library archive raw materialization denied. Connector can read/write source but not compile. No GitHub Actions. No change to historical manifests, overlay or signed proof formats. Next: recover pinned complete engine, execute existing V11.30-VLAN.1 replay gate, qualify fragment/monitor/history and L7 isolation, then wire versioned ingress/journal and prove default forensic plus fast bypass. Do not resume C/D/E until VLAN offline gate passes. Physical NIC remains deferred.
