#!/usr/bin/env python3
"""Apply exactly the I40U native retention correction to the I40T source."""
from pathlib import Path
import hashlib,json,sys
if len(sys.argv)!=2: raise SystemExit('usage: i40u_apply_native.py NDR/native/src')
p=Path(sys.argv[1])/'ndr_live_pools.c'; here=Path(__file__).resolve().parents[1]
def blob(b): return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
b=p.read_bytes()
if blob(b)!='19bf44710d2e9886fbc5eedec2e571b5568a6abf':raise SystemExit('HOLD wrong native main baseline')
s=b.decode('utf-8')
for e in json.loads((here/'tools/i40u_native_edits.json').read_text())['ndr_live_pools.c']:
    if s.count(e['old'])!=1: raise SystemExit('HOLD native anchor mismatch')
    s=s.replace(e['old'],e['new'],1)
b=s.encode('utf-8')
if blob(b)!='c468bfb74387ce56e2b83a0572b4b9fe2bd390f6':raise SystemExit('HOLD patched native main blob mismatch')
p.write_bytes(b)
print('PASS exact I40U native main blob; native build still required')
