#!/usr/bin/env python3
"""Apply I40O candidate edits to exact native baseline, no partial writes on mismatch."""
import argparse, hashlib, json
from pathlib import Path
P=Path(__file__).resolve().parents[1]
BASE={'ndr_tcp_http.h':'403c3d388c735811131d176836b39a0adba21378','ndr_l7_arena.h':'9a4a090a9ea8efaad4e325b7e54e5cb2eaa2747a','ndr_ip_frag.h':'06f3685834548a07bbcdd48803c7704f91ed665c'}
def blob(data): return hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('native_dir',type=Path);p.add_argument('--check',action='store_true');a=p.parse_args()
    edits=json.loads((P/'tools/i40o_native_edits.json').read_text()); out={}
    for name, changes in edits.items():
        f=a.native_dir/name; raw=f.read_bytes();s=raw.decode()
        if name in BASE and blob(raw)!=BASE[name]:raise SystemExit(f'baseline mismatch: {name}')
        for c in changes:
            if s.count(c['old'])!=1:raise SystemExit(f'edit anchor mismatch: {name}: {c["old"][:90]}')
            s=s.replace(c['old'],c['new'],1)
        out[f]=s.encode()
    dst=a.native_dir/'ndr_ioc_owner_span.h'
    if dst.exists():raise SystemExit('native hook already present')
    out[dst]=(P/'native/ndr_ioc_owner_span.h').read_bytes()
    for f,b in out.items():
        print(f'{f.name} {blob(b)}')
        if not a.check:f.write_bytes(b)
if __name__=='__main__':main()
