#!/usr/bin/env python3
"""Materialize the pinned R.2 overlay, without changing the historical engine."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

MANIFEST='40b1b9c09a301f3a06d6a6bcd87cb90c473a0825'
OVERLAY='8bfd437f1b9fa1da69bff3633cc79d93a7568288'
EXTRAS={'src/ndr_incident_witness.h':'aaf5fac53859932ee9d20dc9725352e12eee9689',
        'src/ndr_witness_source.h':'33d9ce88d3b3af879e3b04878f95a13f47672983'}
BASE='e0db2fb7bbc177b545adc28ff0decda23010e0c2'

def blob(data):
    return hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()

def need(ok,why):
    if not ok:raise ValueError(why)

def path_ok(name):
    return isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9_./-]+',name) and all(x not in ('','.','..') for x in name.split('/'))

def read_verified(root,name,want):
    need(path_ok(name),'UNSAFE_PATH')
    p=root/name
    need(p.resolve()==p and p.is_file(),'NOT_REGULAR_SOURCE:'+name)
    data=p.read_bytes()
    need(blob(data)==want,'BLOB_MISMATCH:'+name)
    return data

def apply_overlay(data,spec):
    need(blob(data)==spec['base_blob'],'OVERLAY_BASE_MISMATCH')
    source=data.decode('utf-8')
    for old,new in spec['replacements']:
        need(bool(old) and source.count(old)==1,'OVERLAY_ANCHOR_NOT_UNIQUE')
        source=source.replace(old,new,1)
    data=source.encode('utf-8')
    need(blob(data)==spec['result_blob'],'OVERLAY_RESULT_MISMATCH')
    return data

def materialize(root,out,manifest,overlay,extras):
    root=root.resolve();out=out.absolute()
    need(not out.exists() and not out.is_symlink() and out.parent.is_dir(),'OUTPUT_MUST_BE_NEW')
    pins={}
    for line in manifest.decode().splitlines():
        sha,name=line.split()
        need(re.fullmatch(r'[0-9a-f]{40}',sha) and path_ok(name) and name not in pins,'INVALID_MANIFEST')
        pins[name]=sha
    need(not set(pins)&set(extras),'DUPLICATE_EXTRA')
    pins.update(extras)
    files={name:read_verified(root,name,sha) for name,sha in pins.items()}
    seen=set()
    for spec in overlay['files']:
        name=spec['path']
        need(name in files and name not in seen,'INVALID_OVERLAY_FILE')
        files[name]=apply_overlay(files[name],spec);seen.add(name)
    temp=Path(tempfile.mkdtemp(prefix='.ndr-r2-',dir=out.parent))
    try:
        for name,data in files.items():
            p=temp/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        need(not out.exists() and not out.is_symlink(),'OUTPUT_ALREADY_EXISTS')
        temp.rename(out)
    finally:
        if temp.exists():shutil.rmtree(temp)
    return len(files),len(seen)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    root=a.source.resolve()
    try:
        manifest=read_verified(root,'tools/ENGINE_V11_29O.blobs',MANIFEST)
        overlay=json.loads(read_verified(root,'tools/ENGINE_V11_29R2.overlay.json',OVERLAY))
        need(overlay['schema']=='hfx.ndr.engine.overlay.v1' and overlay['base_ref']==BASE,'WRONG_OVERLAY')
        need(len(manifest.splitlines())==20 and len(overlay['files'])==2,'WRONG_INVENTORY')
        n,k=materialize(root,a.output,manifest,overlay,EXTRAS)
        print(f'PASS materialized {n} pinned inputs, {k} overlay files; no compilation performed')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',e);return 1
if __name__=='__main__':raise SystemExit(main())
