#!/usr/bin/env python3
"""Stage a separate engine source tree; no edits to the source baseline."""
import hashlib, pathlib, shutil, sys
if len(sys.argv)!=3:
    raise SystemExit('usage: stage_direct.py REPO_ROOT NEW_OUTPUT_DIRECTORY')
root,out=map(pathlib.Path,sys.argv[1:]); here=pathlib.Path(__file__).resolve().parent
engine=root/'experiments/v11_30_vlan5k_engine/src'
def blob(p):
    b=p.read_bytes();return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
old=engine/'ndr_live_pools.c'; vlan=engine/'ndr_vlan.h'
if blob(old)!='212537c268ea15f4fb734ca41da85b4f8318dcaf' or blob(vlan)!='91aba73c08d6a36a3b91136eb0ff1588bb585bb3':
    raise SystemExit('baseline drift')
if blob(here/'ndr_wire.h')!='425a19146b908b20cc1fb3443b4c78a777a04bad':
    raise SystemExit('wire header drift')
if out.resolve().is_relative_to(engine.resolve()):
    raise SystemExit('output must be outside baseline source')
s=old.read_text(); a=s.index('static bool decode_vlan_core('); z=s.index('/* Failed network decode',a)
shutil.copytree(engine,out)
for name in ['ndr_wire.h','direct_l2.h','direct_core.h']:
    shutil.copyfile(here/name,out/name)
(out/'ndr_live_pools.c').write_text(s[:a]+'#include "ndr_wire.h"\n#include "direct_l2.h"\n#define direct_core decode_vlan_core\n#include "direct_core.h"\n#undef direct_core\n'+s[z:])
