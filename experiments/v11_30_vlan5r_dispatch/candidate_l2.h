#include "ndr_wire.h"
static inline HfxVlanView candidate_vlan_parse(const uint8_t *b,size_t n,unsigned dlt,const HfxVlanAux *aux){
    HfxVlanView v={0};size_t head,typ_off;
    if(!b&&n){v.status=HFX_VLAN_SHORT;return v;}
    switch(dlt){
    case 1:head=sizeof(NdrEth);typ_off=offsetof(NdrEth,type);break;
    case 113:head=sizeof(NdrSll);typ_off=offsetof(NdrSll,type);break;
    case 276:head=sizeof(NdrSll2);typ_off=offsetof(NdrSll2,type);break;
    case 101:if(aux&&aux->present){v.status=HFX_VLAN_AUX_UNKNOWN;return v;}
        if(!n){v.status=HFX_VLAN_SHORT;return v;}
        v.type=(b[0]>>4)==4?0x0800u:(b[0]>>4)==6?0x86ddu:0u;
        if(!v.type)v.status=HFX_VLAN_NON_IP;
        return v;
    default:v.status=HFX_VLAN_DLT;return v;
    }
    const uint8_t *l2=ndr_wire_at(b,n,0,head);
    if(!l2){v.status=HFX_VLAN_SHORT;return v;}
    v.l3=head;v.type=hfx_vlan_be16(l2+typ_off);
    if(aux&&aux->present){
        if(!aux->tpid_known||!hfx_vlan_tpid(aux->tpid)){
            v.stack.tag[0]=(HfxVlanTag){aux->tpid,aux->tci,true};v.stack.count=1;
            v.status=HFX_VLAN_AUX_UNKNOWN;return v;
        }
        v.status=hfx_vlan_add(&v,aux->tpid,aux->tci,true);if(v.status)return v;
    }
    while(hfx_vlan_tpid(v.type)){
        if(v.stack.count==HFX_VLAN_MAX){v.status=HFX_VLAN_DEPTH;return v;}
        const uint8_t *tag=NDR_WIRE_AT(b,n,v.l3,NdrVlan);
        if(!tag){v.status=HFX_VLAN_SHORT;return v;}
        v.status=hfx_vlan_add(&v,v.type,NDR_WIRE_U16(tag,NdrVlan,tci),false);
        v.type=NDR_WIRE_U16(tag,NdrVlan,type);v.l3+=sizeof(NdrVlan);
        if(v.status)return v;
    }
    if(v.type!=0x0800u&&v.type!=0x86ddu)v.status=HFX_VLAN_NON_IP;
    else if(n==v.l3)v.status=HFX_VLAN_SHORT;
    return v;
}
