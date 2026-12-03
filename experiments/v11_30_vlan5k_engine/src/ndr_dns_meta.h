#ifndef HFX_NDR_DNS_META_H
#define HFX_NDR_DNS_META_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "ndr_vlan.h"
#define HFX_DNS_LIMIT 4096u
#define HFX_DNS_RR_LIMIT 128u
#define HFX_DNS_SLOTS 1024u
#define HFX_DNS_WAYS 4u
#define HFX_DNS_TTL UINT64_C(10000000000)
typedef enum {HFX_DNS_OK,HFX_DNS_MALFORMED,HFX_DNS_PROFILE_HOLD} HfxDnsParse;
typedef struct {
    uint16_t id,type,qclass,name_len,answers;uint8_t name[255],rcode;bool response,truncated;
} HfxDnsMessage;
typedef struct {
    uint64_t queries,responses,matched,repeated_queries,duplicate_responses,unmatched_responses;
    uint64_t expired_pending,pending_at_end,capacity_hold,late_hold,reuse_hold,ambiguous_responses;
    uint64_t malformed,profile_hold,checksum_hold,reference_hold,header_skipped;
} HfxDnsStats;
typedef struct {
    uint64_t source,first_ns,last_ns;
    HfxVlanDomain domain;
    uint8_t ipver,client[16],server[16],name[255],state;
    uint16_t client_port,server_port,id,type,qclass,name_len;
} HfxDnsTxn;
static inline uint16_t hfx_dns_u16(const uint8_t *p){return (uint16_t)((unsigned)p[0]*256u+p[1]);}
/* Strict profile: a compression pointer may target only a prior decoded name
 * boundary. RDATA is opaque; pointers into unparsed RDATA are profile HOLD. */
static inline HfxDnsParse hfx_dns_name(const uint8_t *b,size_t n,size_t *cursor,
        uint8_t seen[HFX_DNS_LIMIT/8u],uint8_t *out,uint16_t *outlen){
    size_t pos=*cursor,end=0,used=0;bool jumped=false;
    for(unsigned steps=0;steps<256u;steps++){
        if(pos>=n)return HFX_DNS_MALFORMED;
        size_t start=pos;uint8_t c=b[pos++];
        if((c&0xc0u)==0xc0u){
            if(pos>=n)return HFX_DNS_MALFORMED;
            size_t target=((size_t)(c&63u)<<8)|b[pos++];
            if(target<12u||target>=start)return HFX_DNS_MALFORMED;
            if(!(seen[target/8u]&(uint8_t)(1u<<(target%8u))))return HFX_DNS_PROFILE_HOLD;
            if(!jumped){end=pos;jumped=true;}
            seen[start/8u]|=(uint8_t)(1u<<(start%8u));pos=target;continue;
        }
        if(c&0xc0u)return HFX_DNS_PROFILE_HOLD;
        if(c>n-pos||used+1u+c>255u)return HFX_DNS_MALFORMED;
        seen[start/8u]|=(uint8_t)(1u<<(start%8u));
        if(out)out[used]=c;
        used++;
        for(unsigned j=0;j<c;j++){uint8_t v=b[pos+j];if(v>='A'&&v<='Z')v=(uint8_t)(v+32u);if(out)out[used+j]=v;}
        pos+=c;used+=c;
        if(!c){*cursor=jumped?end:pos;if(outlen)*outlen=(uint16_t)used;return HFX_DNS_OK;}
    }
    return HFX_DNS_MALFORMED;
}
static inline HfxDnsParse hfx_dns_parse(const uint8_t *b,size_t n,HfxDnsMessage *out){
    if(n<12u)return HFX_DNS_MALFORMED;
    if(n>HFX_DNS_LIMIT)return HFX_DNS_PROFILE_HOLD;
    uint16_t flags=hfx_dns_u16(b+2),qd=hfx_dns_u16(b+4),an=hfx_dns_u16(b+6);
    uint32_t rr=(uint32_t)an+hfx_dns_u16(b+8)+hfx_dns_u16(b+10);
    if((flags&0x7800u)||qd!=1u||rr>HFX_DNS_RR_LIMIT)return HFX_DNS_PROFILE_HOLD;
    if(flags&0x0040u)return HFX_DNS_MALFORMED; /* reserved Z bit */
    HfxDnsMessage m={0};m.id=hfx_dns_u16(b);m.response=(flags&0x8000u)!=0;
    m.truncated=(flags&0x0200u)!=0;m.rcode=(uint8_t)(flags&15u);m.answers=an;
    if(m.truncated)return HFX_DNS_PROFILE_HOLD;
    uint8_t seen[HFX_DNS_LIMIT/8u]={0};size_t p=12;
    HfxDnsParse r=hfx_dns_name(b,n,&p,seen,m.name,&m.name_len);
    if(r!=HFX_DNS_OK)return r;
    if(n-p<4u)return HFX_DNS_MALFORMED;
    m.type=hfx_dns_u16(b+p);m.qclass=hfx_dns_u16(b+p+2);p+=4;
    for(uint32_t i=0;i<rr;i++){
        r=hfx_dns_name(b,n,&p,seen,NULL,NULL);if(r!=HFX_DNS_OK)return r;
        if(n-p<10u)return HFX_DNS_MALFORMED;
        uint16_t len=hfx_dns_u16(b+p+8);p+=10;
        if(len>n-p)return HFX_DNS_MALFORMED;
        p+=len; /* RR envelope only, never interpret opaque RDATA. */
    }
    if(p!=n)return HFX_DNS_MALFORMED;
    *out=m;return HFX_DNS_OK;
}
static inline uint64_t hfx_dns_hash_bytes(uint64_t h,const uint8_t *p,size_t n){
    for(size_t i=0;i<n;i++)h=(h^p[i])*UINT64_C(1099511628211);
    return h;
}
static inline uint64_t hfx_dns_hash(const HfxDnsTxn *k){
    uint64_t h=hfx_vlan_mix(UINT64_C(14695981039346656037),&k->domain);size_t n=k->ipver==4?4u:16u;
    for(unsigned i=0;i<8;i++)h=(h^(uint8_t)(k->source>>(i*8u)))*UINT64_C(1099511628211);
    h=hfx_dns_hash_bytes(h,k->client,n);h=hfx_dns_hash_bytes(h,k->server,n);
    const uint16_t words[]={k->client_port,k->server_port,k->id,k->type,k->qclass};
    for(unsigned i=0;i<5;i++){h=(h^(uint8_t)(words[i]>>8))*UINT64_C(1099511628211);h=(h^(uint8_t)words[i])*UINT64_C(1099511628211);}
    return hfx_dns_hash_bytes(h,k->name,k->name_len);
}
static inline bool hfx_dns_equal(const HfxDnsTxn *a,const HfxDnsTxn *b){
    size_t n=a->ipver==4?4u:16u;
    return a->state&&a->source==b->source&&hfx_vlan_equal(&a->domain,&b->domain)&&a->ipver==b->ipver&&a->client_port==b->client_port&&
        a->server_port==b->server_port&&a->id==b->id&&a->type==b->type&&a->qclass==b->qclass&&
        a->name_len==b->name_len&&!memcmp(a->client,b->client,n)&&!memcmp(a->server,b->server,n)&&
        !memcmp(a->name,b->name,a->name_len);
}
/* One writer per shard. State 1=pending, 2=matched, 3=ambiguous reuse. No live eviction. */
static inline void hfx_dns_observe(HfxDnsTxn *pool,HfxDnsStats *s,const HfxDnsMessage *m,
        uint64_t source,uint8_t ver,const uint8_t src[16],const uint8_t dst[16],
        uint16_t sport,uint16_t dport,uint64_t stamp,const HfxVlanDomain *domain){
    if((ver!=4&&ver!=6)||!m->name_len||m->name_len>255u||sport==dport||
       (m->response?sport!=53u:dport!=53u)){s->profile_hold++;return;}
    HfxDnsTxn key={0};key.source=source;key.domain=*domain;key.ipver=ver;key.id=m->id;key.type=m->type;key.qclass=m->qclass;
    key.name_len=m->name_len;memcpy(key.name,m->name,m->name_len);
    memcpy(key.client,m->response?dst:src,ver==4?4u:16u);memcpy(key.server,m->response?src:dst,ver==4?4u:16u);
    key.client_port=m->response?dport:sport;key.server_port=m->response?sport:dport;
    if(m->response)s->responses++;else s->queries++;
    size_t start=(size_t)(hfx_dns_hash(&key)%(HFX_DNS_SLOTS/HFX_DNS_WAYS))*HFX_DNS_WAYS;
    HfxDnsTxn *hit=NULL,*free_slot=NULL;
    for(unsigned i=0;i<HFX_DNS_WAYS;i++){
        HfxDnsTxn *t=&pool[start+i];
        if(t->state&&stamp>=t->first_ns&&stamp-t->first_ns>HFX_DNS_TTL){
            if(t->state==1)s->expired_pending++;
            memset(t,0,sizeof *t);
        }
        if(hfx_dns_equal(t,&key))hit=t;
        if(!t->state&&!free_slot)free_slot=t;
    }
    if(hit){
        if(stamp<hit->last_ns){s->late_hold++;return;}
        hit->last_ns=stamp;
        if(m->response){
            if(hit->state==1){hit->state=2;s->matched++;}
            else if(hit->state==2)s->duplicate_responses++;
            else s->ambiguous_responses++;
        }else if(hit->state==1)s->repeated_queries++;
        else{hit->state=3;s->reuse_hold++;}
        return;
    }
    if(m->response){s->unmatched_responses++;return;}
    if(!free_slot){s->capacity_hold++;return;}
    key.first_ns=key.last_ns=stamp;key.state=1;*free_slot=key;
}
static inline void hfx_dns_finish(const HfxDnsTxn *pool,HfxDnsStats *s){
    s->pending_at_end=0;for(unsigned i=0;i<HFX_DNS_SLOTS;i++)if(pool[i].state==1)s->pending_at_end++;
}
#endif
