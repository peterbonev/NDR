#!/usr/bin/env python3
"""Materialize V11.30A from exact historical O inputs into a new directory."""
import argparse
import json
from pathlib import Path
from materialize_engine_v1129r2 import materialize, need, read_verified

BASE='a8d9576c6798e38b1bad312d54c8e449c21872b0'
MANIFEST='40b1b9c09a301f3a06d6a6bcd87cb90c473a0825'
OVERLAY='3f512e0781469934454ced2a6e16c9fad8e02782'
EXTRAS={'src/ndr_mode_policy.h':'eb71e3cb7495eae2d734538478805f71e075a63f'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args();root=a.source.resolve()
    try:
        manifest=read_verified(root,'tools/ENGINE_V11_29O.blobs',MANIFEST)
        overlay=json.loads(read_verified(root,'tools/ENGINE_V11_30A.overlay.json',OVERLAY))
        need(overlay['schema']=='hfx.ndr.engine.overlay.v1' and overlay['base_ref']==BASE,'WRONG_OVERLAY')
        need(len(manifest.splitlines())==20 and len(overlay['files'])==1,'WRONG_INVENTORY')
        n,k=materialize(root,a.output,manifest,overlay,EXTRAS)
        print(f'PASS materialized {n} pinned inputs, {k} overlay files; no compilation performed')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',e);return 1
if __name__=='__main__':raise SystemExit(main())
