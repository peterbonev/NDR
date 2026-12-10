#!/usr/bin/env python3
"""Apply I40R optional offline screen to exact I40Q native source, locally."""
from pathlib import Path
import hashlib,json,sys
if len(sys.argv)!=2: raise SystemExit('usage: i40r_apply_native.py NDR/native/src')
root=Path(sys.argv[1]);here=Path(__file__).resolve().parents[1]
p=root/'ndr_live_pools.c';data=p.read_bytes()
assert hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()=='f2c7bc7f0f0df1453e7ad06121187f6df7a31f10','wrong native baseline'
s=data.decode('utf-8');edits=json.loads((here/'tools/i40r_native_edits.json').read_text())['ndr_live_pools.c']
for e in edits:
    assert s.count(e['old'])==1,'anchor mismatch: '+e['old'][:80]
    s=s.replace(e['old'],e['new'],1)
assert not (root/'ndr_ioc_offline_worker.h').exists(),'header already exists'
p.write_bytes(s.encode('utf-8'));(root/'ndr_ioc_offline_worker.h').write_bytes((here/'native/ndr_ioc_offline_worker.h').read_bytes())
print('I40R source anchors applied; full native build still required')
