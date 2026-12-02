#!/usr/bin/env python3
"""Build a separate VLAN experiment tree from exact historical inputs."""
import argparse
import json
from pathlib import Path
from materialize_engine_v1129r2 import materialize, need, read_verified

BASE='15fa31cc9b91f042d884eb3976e4e2e56da8d545'
MANIFEST='40b1b9c09a301f3a06d6a6bcd87cb90c473a0825'
OVERLAY='a6a51d81c2d76fd4bef9f28ac73b3928169301ba'
EXTRAS={
    'src/ndr_vlan.h':'91aba73c08d6a36a3b91136eb0ff1588bb585bb3',
    'src/ndr_vlan_linux.h':'b03816254cf1d616a219fc3f5eea42fe2dd30a8d',
    'src/ndr_vlan_report.h':'c4a6fef953e04d665cf5508a7294714b4f487ea3',
    'src/ndr_ingress_abi.h':'72a0c26a8b3409dfe837c42b48b29d0569b911eb',
    'tests/vlan_unit.c':'b2d7a2820de48f3d2a859760f385114403677b2f',
    'tests/vlan_aux_unit.c':'2ca13e0e42437ab1085b7220c12ba31538e30a45',
    'tests/vlan_state_unit.c':'ca4a38bfcadb8b9fbda155f94fd8031edc74f33a',
}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args();root=a.source.resolve()
    try:
        manifest=read_verified(root,'tools/ENGINE_V11_29O.blobs',MANIFEST)
        overlay=json.loads(read_verified(root,'tools/ENGINE_V11_30_VLAN.overlay.json',OVERLAY))
        need(overlay['schema']=='hfx.ndr.engine.overlay.v1' and overlay['base_ref']==BASE,'WRONG_OVERLAY')
        need(len(manifest.splitlines())==20 and len(overlay['files'])==8,'WRONG_INVENTORY')
        need(sum(len(x['replacements']) for x in overlay['files'])==100,'WRONG_REPLACEMENT_COUNT')
        n,k=materialize(root,a.output,manifest,overlay,EXTRAS)
        print(f'PASS materialized {n} pinned inputs, {k} overlay files; no compilation performed')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',e);return 1
if __name__=='__main__':raise SystemExit(main())
