/* Direct metadata publication. Bounds invariant: off <= n after L2 admission. */
static inline HfxVlanStatus direct_tag(PacketRecord *p,uint16_t tpid,uint16_t tci,bool aux){
    unsigned i=p->vlan.count;
    if(i>=HFX_VLAN_MAX)return HFX_VLAN_DEPTH;
    p->vlan.tag[i]=(HfxVlanTag){tpid,tci,aux};p->vlan.count++;
    uint16_t vid=hfx_vlan_vid(tci);
    if(vid==4095u)return HFX_VLAN_RESERVED;
    p->vlan_domain.tpid[i]=tpid;p->vlan_domain.vid[i]=vid;p->vlan_domain.count++;
    return HFX_VLAN_OK;
}
static inline HfxVlanStatus direct_one(const uint8_t *b,size_t n,size_t *off,uint16_t *type,PacketRecord *p){
    if(p->vlan.count==HFX_VLAN_MAX)return HFX_VLAN_DEPTH;
    if(n-*off<sizeof(NdrVlan))return HFX_VLAN_SHORT;
    const uint8_t *tag=b+*off;
    HfxVlanStatus s=direct_tag(p,*type,NDR_WIRE_U16(tag,NdrVlan,tci),false);
    *type=NDR_WIRE_U16(tag,NdrVlan,type);*off+=sizeof(NdrVlan);
    return s;
}
static inline HfxVlanStatus direct_l2(const uint8_t *b,size_t n,unsigned dlt,const HfxVlanAux *aux,PacketRecord *p,size_t *off,uint16_t *type){
    p->vlan=(HfxVlanStack){0};p->vlan_domain=(HfxVlanDomain){0};
    if(!b&&n)return HFX_VLAN_SHORT;
    size_t head,typ_off;
    switch(dlt){
    case 1:head=sizeof(NdrEth);typ_off=offsetof(NdrEth,type);break;
    case 113:head=sizeof(NdrSll);typ_off=offsetof(NdrSll,type);break;
    case 276:head=sizeof(NdrSll2);typ_off=offsetof(NdrSll2,type);break;
    case 101:
        if(aux&&aux->present)return HFX_VLAN_AUX_UNKNOWN;
        if(!n)return HFX_VLAN_SHORT;
        *off=0;unsigned v=b[0]>>4;*type=v==4?0x0800u:v==6?0x86ddu:0;
        return *type?HFX_VLAN_OK:HFX_VLAN_NON_IP;
    default:return HFX_VLAN_DLT;
    }
    if(n<head)return HFX_VLAN_SHORT;
    *off=head;*type=ndr_wire_be16(b+typ_off);
    if(aux&&aux->present){
        if(!aux->tpid_known||!hfx_vlan_tpid(aux->tpid)){
            p->vlan.tag[0]=(HfxVlanTag){aux->tpid,aux->tci,true};p->vlan.count=1;
            return HFX_VLAN_AUX_UNKNOWN;
        }
        HfxVlanStatus s=direct_tag(p,aux->tpid,aux->tci,true);if(s)return s;
    }
    if(hfx_vlan_tpid(*type)){
        HfxVlanStatus s=direct_one(b,n,off,type,p);if(s)return s;
        if(hfx_vlan_tpid(*type)){
            s=direct_one(b,n,off,type,p);if(s)return s;
            while(hfx_vlan_tpid(*type)){s=direct_one(b,n,off,type,p);if(s)return s;}
        }
    }
    if(*type!=0x0800u&&*type!=0x86ddu)return HFX_VLAN_NON_IP;
    return n==*off?HFX_VLAN_SHORT:HFX_VLAN_OK;
}
