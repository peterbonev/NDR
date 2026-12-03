# VLAN.4 preflight — offline DNS and UDP fragment isolation

Baseline 15d012664a53e61134447d75f0dde952d4a4d2f3. VLAN.3d full engine execution remains HOLD.
VLAN.4 is prepared, not qualified. No production source changed.

New tools/test_engine_vlan4.py creates synthetic IPv4 UDP/DNS fixtures
with identical addresses, ports, DNS transaction IDs, IP fragment IDs
and two distinct ordered QinQ tag stacks. PCP/DEI changes are not
domain changes. Independent Python checksum and packet parsing oracle
verified these four cases locally:

| Fixture | Frames | Queries | Responses | Matched | Unmatched | Pending | Reassembled UDP | Incomplete IP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dns_positive | 4 | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| dns_negative | 2 | 1 | 1 | 0 | 1 | 1 | 0 | 0 |
| frag_positive | 4 | 2 | 0 | 0 | 0 | 2 | 2 | 0 |
| frag_negative | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |

Local execution: python3 tools/test_engine_vlan4.py --fixtures-only
4/4 cases PASS, 12 frames total; Python syntax check PASS.
Test source Git blob 8b028f9aadbd750fedfe0a9be48da31b5d9fa3ca.

Prepared engine matrix: 4 scenarios x 2 capture formats x 3 compiler
configurations x 2 L7 reference modes = 48 offline runs.
All 48 remain unexecuted. No engine binaries are available locally.
The one-shard choice deliberately exercises identity discrimination
within the same state table; multishard concurrency, IPv6 fragmentation,
TCP fragmentation, live AUXDATA and forensic persistence remain separate
qualification work.

After obtaining the full pinned source tree on local Linux:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_vlan3b.sh . /tmp/ndr-vlan3d-build
python3 tools/test_engine_vlan4.py --build /tmp/ndr-vlan3d-build
```

Compiler sandbox GitHub DNS failure persists. No GitHub Actions,
live capture, network traffic generation, or runtime changes.
No gate promotion until executed engine evidence.
