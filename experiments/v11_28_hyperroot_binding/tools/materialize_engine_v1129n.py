#!/usr/bin/env python3
"""Materialize the pinned V11.28 engine from two verified offline source capsules.
No network, executable loading, extraction of arbitrary paths, or source editing.
The manifest is pinned independently of the capsule metadata. Use a trusted parent.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import shutil

COMMIT='809a7ddf77d72156cbe7f397dabacdd27925030a'
MANIFEST_SHA='b37c46427ba14072c51190ac6dbba6abd2848019'
FORMAT='NDR_SOURCE_CAPSULE_V1'
MAX_CAPSULE_BYTES=512*1024
MAX_SOURCE_BYTES=128*1024
PATH=re.compile(r'(?:Makefile|src/ndr_[a-z0-9_]+\.[ch])\Z')
SHA=re.compile(r'[0-9a-f]{40}\Z')

class Hold(ValueError):
    pass

def need(ok,reason):
    if not ok:raise Hold(reason)

def git_blob(data):
    return hashlib.sha1(f'blob {len(data)}\0'.encode('ascii')+data).hexdigest()

def manifest_entries(raw,expected_sha=MANIFEST_SHA,expected_count=20):
    need(git_blob(raw)==expected_sha,'MANIFEST_HASH_MISMATCH')
    result={}
    for line in raw.decode('ascii').splitlines():
        fields=line.split()
        need(len(fields)==2,'BAD_MANIFEST_LINE')
        sha,path=fields
        need(SHA.fullmatch(sha) and PATH.fullmatch(path) and path not in result,'BAD_MANIFEST_ENTRY')
        result[path]=sha
    need(len(result)==expected_count,'BAD_MANIFEST_COUNT')
    return result

def unique_object(items):
    result={}
    for k,v in items:
        need(k not in result,'DUPLICATE_JSON_KEY')
        result[k]=v
    return result

def verify_capsules(expected,capsules,commit=COMMIT):
    result={};seen=set()
    for raw in capsules:
        need(len(raw)<=MAX_CAPSULE_BYTES,'CAPSULE_TOO_LARGE')
        data=json.loads(raw,object_pairs_hook=unique_object)
        need(isinstance(data,dict) and set(data)=={'format','commit','part','files'},'BAD_CAPSULE_SCHEMA')
        need(data['format']==FORMAT and data['commit']==commit,'CAPSULE_IDENTITY_MISMATCH')
        part=data['part']
        need(type(part) is int and part in (1,2) and part not in seen,'BAD_CAPSULE_PART')
        seen.add(part)
        need(isinstance(data['files'],list) and 0<len(data['files'])<=20,'BAD_FILE_LIST')
        for entry in data['files']:
            need(isinstance(entry,dict) and set(entry)=={'path','sha','size','base64'},'BAD_FILE_SCHEMA')
            path=entry['path'];sha=entry['sha'];size=entry['size'];encoded=entry['base64']
            need(isinstance(path,str) and PATH.fullmatch(path) and path in expected and path not in result,'UNEXPECTED_OR_DUPLICATE_PATH')
            need(sha==expected[path] and type(size) is int and 0<size<=MAX_SOURCE_BYTES and isinstance(encoded,str),'BAD_SOURCE_METADATA')
            try:decoded=base64.b64decode(encoded,validate=True)
            except (ValueError,binascii.Error) as e:raise Hold('BAD_SOURCE_ENCODING') from e
            need(len(decoded)==size and git_blob(decoded)==sha,'SOURCE_HASH_MISMATCH')
            result[path]=decoded
    need(seen=={1,2} and result.keys()==expected.keys(),'INCOMPLETE_CAPSULE')
    return result

def materialize(files,output):
    # Validate all names before creating the destination, even for direct callers.
    need(all(isinstance(p,str) and PATH.fullmatch(p) for p in files),'UNSAFE_PATH')
    output=Path(output)
    output.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        for path,raw in sorted(files.items()):
            dst=output/path
            dst.parent.mkdir(mode=0o700,exist_ok=True)
            with dst.open('xb') as f:f.write(raw)
        for path,raw in files.items():
            need((output/path).read_bytes()==raw,'READBACK_MISMATCH')
    except BaseException:
        shutil.rmtree(output)
        raise

def read_bounded(path,limit):
    with Path(path).open('rb') as f:raw=f.read(limit+1)
    need(len(raw)<=limit,'INPUT_TOO_LARGE')
    return raw

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',type=Path,default=Path(__file__).with_name('ENGINE_V11_29M.blobs'))
    p.add_argument('part1',type=Path);p.add_argument('part2',type=Path)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    try:
        expected=manifest_entries(read_bounded(a.manifest,16*1024))
        files=verify_capsules(expected,[read_bounded(a.part1,MAX_CAPSULE_BYTES),read_bounded(a.part2,MAX_CAPSULE_BYTES)])
        materialize(files,a.output)
        print(json.dumps({'status':'PASS','commit':COMMIT,'files':len(files),'bytes':sum(map(len,files.values())),'output':str(a.output)},sort_keys=True));return 0
    except (OSError,ValueError,TypeError) as e:
        print(json.dumps({'status':'HOLD','reason':str(e)},sort_keys=True));return 1
if __name__=='__main__':raise SystemExit(main())
