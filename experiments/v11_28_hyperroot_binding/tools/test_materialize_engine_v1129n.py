#!/usr/bin/env python3
"""Offline extractor test using actual pinned source files available locally."""
import argparse
import base64
import copy
import json
from pathlib import Path
import tempfile
from materialize_engine_v1129n import (COMMIT,FORMAT,Hold,git_blob,manifest_entries,verify_capsules,materialize)

def reject(fn):
    try:fn()
    except (Hold,OSError,ValueError):return
    raise AssertionError('unexpected acceptance')

def encode(x):return json.dumps(x).encode('ascii')

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);a=p.parse_args()
    full=manifest_entries(a.manifest.read_bytes())
    paths=['src/ndr_flow_pool.h','src/ndr_udp_checksum.h','src/ndr_udp_fragment.h']
    expected={k:full[k] for k in paths}
    items=[]
    for path in paths:
        raw=(a.source/path).read_bytes();assert git_blob(raw)==expected[path]
        items.append({'path':path,'sha':expected[path],'size':len(raw),'base64':base64.b64encode(raw).decode('ascii')})
    docs=[{'format':FORMAT,'commit':COMMIT,'part':i+1,'files':xs} for i,xs in enumerate((items[:2],items[2:]))]
    def verify(ds):return verify_capsules(expected,[encode(d) for d in ds])
    with tempfile.TemporaryDirectory() as d:
        out=Path(d)/'source';files=verify(docs);materialize(files,out)
        assert all((out/k).read_bytes()==(a.source/k).read_bytes() for k in paths)
        reject(lambda:materialize(files,out));assert all(git_blob((out/k).read_bytes())==expected[k] for k in paths)
        mutations=[lambda x:x[0].update(commit='0'*40),lambda x:x[1].update(part=1),lambda x:x[0]['files'].pop(),lambda x:x[1]['files'].append(copy.deepcopy(x[0]['files'][0])),lambda x:x[0]['files'][0].update(path='../escape'),lambda x:x[0]['files'][0].update(sha='0'*40),lambda x:x[0]['files'][0].update(size=1),lambda x:x[0]['files'][0].update(base64='!invalid'),lambda x:x[0]['files'][0].update(base64=base64.b64encode(b'wrong').decode()),lambda x:x[0]['files'][0].update(path='src/ndr_not_pinned.h')]
        # Coherent payload mutation with same size and unchanged declared hash.
        def mutate(x):
            item=x[0]['files'][0];raw=bytearray(base64.b64decode(item['base64']));raw[0]^=1;item['base64']=base64.b64encode(raw).decode()
        mutations.append(mutate)
        for change in mutations:
            bad=copy.deepcopy(docs);change(bad);reject(lambda:verify(bad))
        reject(lambda:verify(docs[:1]));reject(lambda:manifest_entries(a.manifest.read_bytes()+b'\n'))
        reject(lambda:materialize({'../escape':b'x'},Path(d)/'bad'));assert not (Path(d)/'bad').exists()
    print('PASS: pinned 20-entry manifest, exact 3-source fixture extraction, 15 rejection cases (including no overwrite); full capsules not locally mounted')
if __name__=='__main__':main()
