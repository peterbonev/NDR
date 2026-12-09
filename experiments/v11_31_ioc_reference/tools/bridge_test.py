#!/usr/bin/env python3
"""Offline I40C fixture bridge; no remote fetching. One fixed source only."""
import ctypes as C, hashlib, json, pathlib, sys, tempfile
from i40c_ingest import canonical, build
P=pathlib.Path(__file__).resolve().parents[1]
class Hits(C.Structure):
    _fields_=[('generation',C.c_uint64),('n',C.c_uint),('offsets',C.c_uint64*8)]
lib=C.CDLL(sys.argv[1]); v=C.c_void_p; u=C.c_uint; q=C.c_uint64
for name,args,ret in [('hr_open',[C.c_char_p,C.c_int,C.c_size_t,C.POINTER(C.c_uint32)],v),('hr_close',[v],None),('hr_begin',[v],C.c_int),('hr_end',[v,C.c_int],C.c_int),('hr_add',[v,u,v,u,u,q,q,q,C.c_int,v],C.c_int),('hr_lookup',[v,u,v,u,q,C.POINTER(Hits)],C.c_int),('hr_readonly',[v],C.c_int),('hr_bytes',[v],q)]:
    f=getattr(lib,name);f.argtypes=args;f.restype=ret
manifest=json.loads((P/'evidence-inherited/feodo_manifest.json').read_text()); raw=(P/'evidence-inherited/feodo_projection.json').read_bytes(); blob,records,m=build(raw,manifest['format'],manifest['source'],manifest['source_url'],manifest['as_of_epoch']);assert m==manifest and records==json.loads((P/'evidence-inherited/feodo_observations.json').read_text())
assert len(records)==5 and m['active_records']==0
caps=(C.c_uint32*7)(0,64,0,0,0,0,0)
with tempfile.TemporaryDirectory() as d:
    path=str(pathlib.Path(d)/'feodo.bin').encode();s=lib.hr_open(path,1,1<<20,caps);assert s and lib.hr_begin(s)
    for r in records:
        obs={k:v for k,v in r.items() if k not in ('record_sha256','eligible_at_build')}; digest=hashlib.sha256(json.dumps(obs,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()).digest();assert digest.hex()==r['record_sha256'];k=canonical(r['kind'],r['value']);n=int.from_bytes(k[1:3],'big');assert lib.hr_add(s,k[0],k[3:3+n],n,1,1,r['valid_from'],r['expires'],int(r['eligible_at_build']),digest)
    assert lib.hr_end(s,1); length=lib.hr_bytes(s);lib.hr_close(s)
    # Verify exact record provenance in persisted journal (64-byte boot + 32-byte PREP).
    data=pathlib.Path(path.decode()).read_bytes();assert len(data)==length;off=96
    for r in records:
        n=int.from_bytes(data[off+6:off+8],'little');assert data[off+4]==0 and data[off+32:off+64].hex()==r['record_sha256'];off+=64+n
    assert off+32==length;s=lib.hr_open(path,0,1<<20,caps);assert s and not lib.hr_readonly(s)
    for r in records:
        k=canonical(r['kind'],r['value']);n=int.from_bytes(k[1:3],'big');h=Hits();assert lib.hr_lookup(s,k[0],k[3:3+n],n,m['as_of_epoch'],C.byref(h))==0 and h.n==0
    lib.hr_close(s)
print(f'PASS I40C source projection: 5 historical records, 5 evidence digests verified, 0 candidates after replay, {length} journal bytes')
