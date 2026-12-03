# V11.30-VLAN.3c — independent materialization audit

Audited source commit: 5281438f06b7ed31fc1640a8cc8fc65adf174b83.
Status: PINNED_INVENTORY_PASS / OVERLAY_REPRODUCIBILITY_PASS /
COMPLETION_COMPONENT_RETEST_PASS / FULL_ENGINE_BUILD_HOLD /
FULL_ENGINE_REPLAY_HOLD.

## Observed evidence

* The recursive Git tree was not truncated. 32 unique manifest entries
  match their pinned Git blob IDs in the tree; total original input
  size 323696 bytes. This is a remote tree inventory check, not a local
  materialization of all 32 input files.
* Retrieved actual source text for all eight transformed files and
  independently recalculated their Git SHA-1 blob IDs. Applied all
  113 unique replacement anchors sequentially (100 VLAN.1, 7 VLAN.3,
  6 VLAN.3b). All historical base and expected transformed blob IDs
  matched. Engine intermediate and final IDs:

| Stage | Blob |
|---|---|
| Historical engine | 503a75e3a9ad62e4865f77a38cf2d94ad2955d53 |
| VLAN.1 | 2fe124187b833a6981ca4652cfffebe459c125de |
| VLAN.3 | e23e8861772f757214e9e512ff4daa08bf89cf58 |
| VLAN.3b | cfc928e0af668df85d21710afcdc04df792ee9c4 |

| Transformed header | Verified result blob |
|---|---|
| ndr_flow_pool.h | 07dfbaaec7ab48eabd3433537ffc9b1ab8db5b68 |
| ndr_tcp_http.h | 68f194c5ad8be8e2d210518a2659764d80449615 |
| ndr_ip_frag.h | dde62f8fb474e0632652033340ec4b60d71425dc |
| ndr_dns_meta.h | f5b6a272a5487876315e7123e8be0e1c7eac67ac |
| ndr_attack_index.h | e4d1a19dd74d6afe2e8b2c0b44001e891b7dd79b |
| ndr_service_history.h | 1a192f311c2020b2042fbf53598f163189c0c8a7 |
| ndr_scope_monitor.h | 767d263be5977ac7033c4a203b4ed528cbace0ae |

* Recompiled the existing local completion component using strict C11
  native -O2, UBSan, and ASan/UBSan. Verified the local header and
  test Git blob IDs match the repository pins. Each binary returned
  PASS 1024 fault masks, 9 boundary/accounting cases. Total 3099.
  This retest is not new coverage and is not an engine run.

## Execution blocker and handoff

The compiler is available locally, but git ls-remote returned
"Could not resolve host: github.com". Direct codeload and raw source
download attempts failed. The complete engine source is not present
in the compiler sandbox. Connector access is read/write source access,
not a compiler. No full-engine binaries or integration results were produced.

Obtain the exact archive from:
https://github.com/peterbonev/NDR/archive/5281438f06b7ed31fc1640a8cc8fc65adf174b83.zip

Upload the archive into the development conversation or extract it on
the local Linux machine and run:

```sh
cd NDR-5281438f06b7ed31fc1640a8cc8fc65adf174b83/experiments/v11_28_hyperroot_binding
sh tools/build_engine_vlan3b.sh . /tmp/ndr-vlan3c-build
```

The existing materializer verifies all 32 input blobs before compiling.
No GitHub Actions, live capture, new engine changes or roadmap
advancement in this checkpoint. Forensic default remains HOLD.
VLAN.4 must not start before actual full-engine compilation and
offline replay pass.
