/* Staging adapter: include after the engine PacketRecord declaration. */
#ifndef NDR_VLAN5_PACKET_H
#define NDR_VLAN5_PACKET_H
#include "ndr_vlan.h"
#include "ndr_vlan5_pool.h"
static inline bool ndr5_response_service(uint16_t port){
    switch(port){case 53:case 123:case 161:case 1900:case 389:case 11211:case 19:case 3702:case 10001:case 80:return true;default:return false;}
}
static inline bool ndr5_packet_key(const PacketRecord *p,ndr5_Key *k,unsigned *vector){
    if(!p||!k||!vector||!hfx_vlan_domain_valid(&p->vlan_domain))return false;
    unsigned kind,port,v;
    if(p->have_ports&&ndr5_response_service(p->sport)){kind=2;port=p->sport;v=2;}
    else if(p->have_ports){kind=1;port=p->dport;v=p->protocol==6?1:0;}
    else{kind=3;port=0;v=0;}
    const HfxVlanDomain *d=&p->vlan_domain;
    if(!ndr5_target_key(k,d->namespace_id,d->count,d->tpid,d->vid,p->dst,p->ip_version,p->protocol,kind,port))return false;
    *vector=v;return true;
}
static inline ndr5_Status ndr5_packet_source(ndr5_Pair *pair,unsigned worker,ndr5_Token target,const PacketRecord *p,uint64_t ns,ndr5_Token *out){
    ndr5_Key k;unsigned vector;
    if(!ndr5_packet_key(p,&k,&vector))return ndr5_INVALID;
    if(!pair||!ndr5_registered(pair,worker)||!ndr5_valid(&pair->target,worker,target))return ndr5_STALE;
    /* Do not attach a packet from another target/domain to a valid token. */
    uint64_t words[ndr5_WAYS*ndr5_SW];
    ndr5_read_state(&pair->target.structural,target.r.slot/ndr5_WAYS,words);
    if(memcmp(words+(target.r.slot%ndr5_WAYS)*ndr5_SW,k.w,sizeof k.w))return ndr5_STALE;
    return ndr5_source_acquire(pair,worker,target,p->src,p->ip_version,p->protocol,p->have_ports?p->sport:0,ns,out);
}
#endif
