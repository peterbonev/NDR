#!/usr/bin/env python3
"""Materialize VLAN.3 as a separate exact-source variant. No fetching."""
import argparse
import json
from pathlib import Path
from materialize_engine_v1129r2 import materialize, need, read_verified
from materialize_engine_vlan import BASE, MANIFEST, OVERLAY, EXTRAS

FINAL_BLOB='e23e8861772f757214e9e512ff4daa08bf89cf58'
EXTRA3={
    'src/ndr_vlan_evidence.h':'65cbcc04ff25082f6e39e5b55fbc1802c6672567',
    'tests/vlan_evidence_unit.c':'2cc4ace0b262ad26a4cd6205cd0fdedf53395d7f',
    'tests/vlan_decode_unit.c':'5cac2d4eaa8d94d49a75e6585bc6bc3f5dbe905d',
}
EDITS=json.loads(r'''[
  [
    "static bool decode_vlan(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){",
    "static bool decode_vlan_core(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){"
  ],
  [
    "static bool decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p){",
    "/* Failed network decode must not publish a partial endpoint identity. Keep\n * the L2 observation and raw evidence intact, even on failure. */\nstatic bool decode_vlan(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){\n    bool ok=decode_vlan_core(f,n,dlt,p,rx);\n    if(!ok){\n        p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;\n        p->sport=p->dport=0;\n        memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);\n    }\n    return ok;\n}\nstatic bool decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p){"
  ],
  [
    "atomic_uint_fast64_t vlan_tagged,vlan_auxiliary,vlan_rejected;",
    "atomic_uint_fast64_t vlan_tagged,vlan_auxiliary,vlan_rejected,vlan_invalid_ip;"
  ],
  [
    "    if(!decode_vlan(bytes,n,dlt,p,rx))atomic_fetch_add(&e->invalid,1);",
    "    if(!decode_vlan(bytes,n,dlt,p,rx)){\n        atomic_fetch_add(&e->invalid,1);\n        if(p->vlan_status==HFX_VLAN_OK)atomic_fetch_add(&e->vlan_invalid_ip,1);\n    }"
  ],
  [
    "atomic_load(&e->retire_errors)||atomic_load(&e->vlan_rejected))?\"INCOMPLETE\"",
    "atomic_load(&e->retire_errors)||atomic_load(&e->vlan_rejected)||atomic_load(&e->vlan_invalid_ip))?\"INCOMPLETE\""
  ],
  [
    "\\\"rejected_l2\\\":%\" PRIu64 \",\\\"shared_l2_domain\\\":%s},\",atomic_load(&e->vlan_tagged),atomic_load(&e->vlan_auxiliary),atomic_load(&e->vlan_rejected),",
    "\\\"rejected_l2\\\":%\" PRIu64 \",\\\"rejected_ip\\\":%\" PRIu64 \",\\\"shared_l2_domain\\\":%s},\",atomic_load(&e->vlan_tagged),atomic_load(&e->vlan_auxiliary),atomic_load(&e->vlan_rejected),atomic_load(&e->vlan_invalid_ip),"
  ],
  [
    "atomic_load(&e->clock_failures)||atomic_load(&e->vlan_rejected))?1:0",
    "atomic_load(&e->clock_failures)||atomic_load(&e->vlan_rejected)||atomic_load(&e->vlan_invalid_ip))?1:0"
  ]
]''')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args();root=a.source.resolve()
    try:
        manifest=read_verified(root,'tools/ENGINE_V11_29O.blobs',MANIFEST)
        overlay=json.loads(read_verified(root,'tools/ENGINE_V11_30_VLAN.overlay.json',OVERLAY))
        need(overlay['schema']=='hfx.ndr.engine.overlay.v1' and overlay['base_ref']==BASE,'WRONG_OVERLAY')
        need(len(manifest.splitlines())==20 and len(overlay['files'])==8,'WRONG_INVENTORY')
        need(sum(len(x['replacements']) for x in overlay['files'])==100,'WRONG_REPLACEMENT_COUNT')
        engine=[x for x in overlay['files'] if x['path']=='src/ndr_live_pools.c']
        need(len(engine)==1 and engine[0]['result_blob']=='2fe124187b833a6981ca4652cfffebe459c125de','WRONG_VLAN1_ENGINE')
        engine[0]['replacements'].extend(EDITS);engine[0]['result_blob']=FINAL_BLOB
        need(len(EDITS)==7,'WRONG_VLAN3_EDIT_COUNT')
        n,k=materialize(root,a.output,manifest,overlay,{**EXTRAS,**EXTRA3})
        print(f'PASS materialized {n} pinned inputs, {k} overlay files; no compilation performed')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',e);return 1
if __name__=='__main__':raise SystemExit(main())
