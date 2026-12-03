#!/usr/bin/env python3
"""Materialize VLAN.3b without modifying the pinned historical variants."""
import argparse
import json
from pathlib import Path
from materialize_engine_v1129r2 import materialize, need, read_verified
from materialize_engine_vlan import BASE, MANIFEST, OVERLAY, EXTRAS
from materialize_engine_vlan3 import EDITS, EXTRA3, FINAL_BLOB as VLAN3_BLOB

FINAL_BLOB='cfc928e0af668df85d21710afcdc04df792ee9c4'
EXTRA3B={
    'src/ndr_vlan_run_gate.h':'71f30ac0779d366f54e5834359bee300c527bbe3',
    'tests/vlan_run_gate_unit.c':'9f1d1ea60ca06cdbe74c4204e7050b38a7d8c7f3',
}
EDITS3B=json.loads(r'''[
  [
    "#include \"ndr_vlan_report.h\"",
    "#include \"ndr_vlan_report.h\"\n#include \"ndr_vlan_run_gate.h\""
  ],
  [
    "    if(!getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&slen))atomic_fetch_add(&e->live_loss_kernel,stats.tp_drops);\n    close(fd);return 0;",
    "    if(getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&slen)<0||slen<sizeof stats){\n        fprintf(stderr,\"PACKET_STATISTICS unavailable or short\\n\");close(fd);return -1;\n    }\n    atomic_fetch_add(&e->live_loss_kernel,stats.tp_drops);\n    close(fd);return 0;"
  ],
  [
    "    uint64_t pkt[TRACKS]={0},wire[TRACKS]={0},syn[TRACKS]={0},bad[TRACKS]={0},sumcheck[TRACKS]={0};",
    "    uint64_t pkt[TRACKS]={0},wire[TRACKS]={0},syn[TRACKS]={0},bad[TRACKS]={0},sumcheck[TRACKS]={0};\n    for(unsigned t=0;t<TRACKS;t++)for(unsigned sh=0;sh<e->n_shards;sh++){\n        Analysis *a=&e->results[t][sh];\n        pkt[t]+=a->packets;wire[t]+=a->wire_bytes;syn[t]+=a->syn;bad[t]+=a->regressions;sumcheck[t]^=a->checksum;\n    }\n    const HfxVlanRunGate completion={\n        .capture_errors=atomic_load(&e->session_skips),.clock_failures=atomic_load(&e->clock_failures),\n        .pool_drops=atomic_load(&e->dropped),.kernel_drops=atomic_load(&e->live_loss_kernel),\n        .unrecycled=unrecycled,.retire_errors=atomic_load(&e->retire_errors),\n        .rejected_l2=atomic_load(&e->vlan_rejected),.rejected_ip=atomic_load(&e->vlan_invalid_ip),\n        .accepted=atomic_load(&e->accepted),.immediate_packets=atomic_load(&e->immediate.packets),\n        .immediate_bytes=atomic_load(&e->immediate.bytes),.packets={pkt[0],pkt[1]},\n        .bytes={wire[0],wire[1]},.track_check={sumcheck[0],sumcheck[1]}\n    };\n    const unsigned completion_failures=hfx_vlan_run_failures(&completion);"
  ],
  [
    "(atomic_load(&e->session_skips)||atomic_load(&e->clock_failures)||unrecycled||atomic_load(&e->retire_errors)||atomic_load(&e->vlan_rejected)||atomic_load(&e->vlan_invalid_ip))?\"INCOMPLETE\":\"COMPLETE\",ncap,2*e->n_shards,2*e->n_shards,e->cap);",
    "completion_failures?\"INCOMPLETE\":\"COMPLETE\",ncap,2*e->n_shards,2*e->n_shards,e->cap);\n    printf(\"\\\"completion_failures\\\":%u,\",completion_failures);"
  ],
  [
    "            pkt[t]+=a->packets;wire[t]+=a->wire_bytes;syn[t]+=a->syn;bad[t]+=a->regressions;sumcheck[t]^=a->checksum;\n",
    ""
  ],
  [
    "    int rc=(atomic_load(&e->session_skips)||atomic_load(&e->clock_failures)||atomic_load(&e->vlan_rejected)||atomic_load(&e->vlan_invalid_ip))?1:0;\n    if(pkt[0]!=pkt[1]||pkt[0]!=atomic_load(&e->accepted)||atomic_load(&e->dropped)||unrecycled||atomic_load(&e->retire_errors))rc=1;",
    "    int rc=completion_failures?1:0;"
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
        need(len(EDITS)==7 and VLAN3_BLOB=='e23e8861772f757214e9e512ff4daa08bf89cf58','WRONG_VLAN3')
        need(len(EDITS3B)==6,'WRONG_VLAN3B_EDIT_COUNT')
        engine[0]['replacements'].extend(EDITS+EDITS3B);engine[0]['result_blob']=FINAL_BLOB
        n,k=materialize(root,a.output,manifest,overlay,{**EXTRAS,**EXTRA3,**EXTRA3B})
        print(f'PASS materialized {n} pinned inputs, {k} overlay files; no compilation performed')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('HOLD',e);return 1
if __name__=='__main__':raise SystemExit(main())
