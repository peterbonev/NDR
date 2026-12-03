#!/usr/bin/env python3
"""Produce staged decoder files from the exact 5k engine; no in-place edits."""
import hashlib, pathlib, subprocess, sys
if len(sys.argv)!=3:
    raise SystemExit('usage: stage.py REPO_ROOT NEW_OUTPUT_DIRECTORY')
root,out=map(pathlib.Path,sys.argv[1:]); here=pathlib.Path(__file__).resolve().parent
engine=root/'experiments/v11_30_vlan5k_engine/src'
old=engine/'ndr_live_pools.c'; vlan=engine/'ndr_vlan.h'
def blob(p):
    b=p.read_bytes();return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
if blob(old)!='212537c268ea15f4fb734ca41da85b4f8318dcaf' or blob(vlan)!='91aba73c08d6a36a3b91136eb0ff1588bb585bb3':
    raise SystemExit('baseline drift')
wire=root/'experiments/v11_30_vlan5p_wire/ndr_wire.h'
if blob(wire)!='425a19146b908b20cc1fb3443b4c78a777a04bad':
    raise SystemExit('wire header drift')
s=old.read_text(); a=s.index('static bool decode_vlan_core('); z=s.index('/* Failed network decode',a)
out.mkdir(parents=True,exist_ok=False)
subprocess.run([sys.executable,str(root/'experiments/v11_30_vlan5p_wire/apply_candidate.py'),str(vlan),str(out/'ndr_vlan.h')],check=True)
(out/'ndr_wire.h').write_bytes(wire.read_bytes())
(out/'ndr_live_pools.c').write_text(s[:a]+(here/'candidate_core.h').read_text()+s[z:])
