#ifndef NDR_5Z_ADAPTER_H
#define NDR_5Z_ADAPTER_H
#include "decoder/ndr_strict.h"
#include "verdict.h"
/* Scope policy: no unresolved priority tags. Explicit PVID mapping remains
 * a future qualified operation; the decoder's observation stays unchanged. */
static inline bool nz_endpoint(const PacketRecord *p){
    if(p->vlan_status!=HFX_VLAN_OK||p->have_ports!=1||p->fragment||
       (p->ip_version!=4&&p->ip_version!=6)||(p->protocol!=6&&p->protocol!=17)||
       !hfx_vlan_domain_valid(&p->vlan_domain)||p->vlan.count!=p->vlan_domain.count)return false;
    for(unsigned i=0;i<p->vlan_domain.count;i++)
        if(!p->vlan_domain.vid[i]||p->vlan_domain.tpid[i]!=p->vlan.tag[i].tpid||
           p->vlan_domain.vid[i]!=hfx_vlan_vid(p->vlan.tag[i].tci))return false;
    return true;
}
/* Exclusive ingress writer only. Envelope lengths must be normalized by the
 * capture source, never guessed from aux tags. 'retained' is a trusted sink
 * receipt; 'authorized_header' is a trusted existing-incident ticket check,
 * NOT a new alarm authority. Adapter never writes capture bytes. */
static inline NzVerdict nz_decode(NdrSlotToken t,PacketRecord *p,const uint8_t *b,
                                 size_t n,size_t cap,size_t wire,unsigned dlt,
                                 const HfxVlanAux *aux,bool aux_valid,uint64_t scope,
                                 bool forensic,bool header_only,bool authorized_header,bool retained){
    NxResult r={NX_INPUT,NX_OK,NX_NONE,0,0,0};
    if(!p)return nz_make(t,r,false,n,cap,wire,forensic,header_only,false);
    if(n>UINT32_MAX||cap>UINT32_MAX||wire>UINT32_MAX||
       (header_only&&(!authorized_header||forensic))||(!header_only&&n!=cap)){
        nx_clear(p);p->vlan=(HfxVlanStack){0};p->vlan_domain=(HfxVlanDomain){0};
        p->vlan_status=HFX_VLAN_SHORT;
        NzVerdict v=nz_make(t,r,false,n,cap,wire,forensic,header_only,retained);
        v.envelope_valid=false;v.evidence_complete=false;return v;
    }
    p->wire_bytes=(uint32_t)wire;p->captured_bytes=(uint32_t)cap;p->prefix_bytes=(uint32_t)n;
    p->header_only=(uint8_t)header_only;p->actual_read_bytes=(uint32_t)n;
    r=nx_decode(b,n,cap,wire,dlt,header_only,aux,aux_valid,p);
    p->vlan_domain.namespace_id=scope;
    return nz_make(t,r,nz_endpoint(p),n,cap,wire,forensic,header_only,retained);
}
#endif
