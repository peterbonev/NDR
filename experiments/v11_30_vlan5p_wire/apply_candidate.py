#!/usr/bin/env python3
"""Stage a copy of the exact 5k L2 decoder; never overwrite the engine."""
import pathlib, sys
if len(sys.argv) != 3:
    raise SystemExit('usage: apply_candidate.py BASELINE_NDR_VLAN_H OUTPUT_NDR_VLAN_H')
src, dst = map(pathlib.Path, sys.argv[1:]); s = src.read_text()
if src.resolve() == dst.resolve():
    raise SystemExit('refusing in-place engine rewrite')
changes = [
    ('#include <stdint.h>', '#include <stdint.h>\n#include "ndr_wire.h"'),
    ('return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);', 'return ndr_wire_be16(p);'),
    ('case 1:head=14;typ_off=12;break;', 'case 1:head=sizeof(NdrEth);typ_off=offsetof(NdrEth,type);break;'),
    ('case 113:head=16;typ_off=14;break;', 'case 113:head=sizeof(NdrSll);typ_off=offsetof(NdrSll,type);break;'),
    ('case 276:head=20;typ_off=0;break;', 'case 276:head=sizeof(NdrSll2);typ_off=offsetof(NdrSll2,type);break;'),
    ('if(n<head){v.status=HFX_VLAN_SHORT;return v;}\n    v.l3=head;v.type=hfx_vlan_be16(b+typ_off);', 'const uint8_t *l2=ndr_wire_at(b,n,0,head);\n    if(!l2){v.status=HFX_VLAN_SHORT;return v;}\n    v.l3=head;v.type=hfx_vlan_be16(l2+typ_off);'),
    ('if(n-v.l3<4){v.status=HFX_VLAN_SHORT;return v;}\n        v.status=hfx_vlan_add(&v,v.type,hfx_vlan_be16(b+v.l3),false);\n        v.type=hfx_vlan_be16(b+v.l3+2);v.l3+=4;', 'const uint8_t *tag=NDR_WIRE_AT(b,n,v.l3,NdrVlan);\n        if(!tag){v.status=HFX_VLAN_SHORT;return v;}\n        v.status=hfx_vlan_add(&v,v.type,NDR_WIRE_U16(tag,NdrVlan,tci),false);\n        v.type=NDR_WIRE_U16(tag,NdrVlan,type);v.l3+=sizeof(NdrVlan);'),
]
for old,new in changes:
    if s.count(old)!=1:
        raise SystemExit('baseline drift: '+old)
    s=s.replace(old,new,1)
with dst.open('x') as out: out.write(s)
