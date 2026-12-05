#ifndef HFX_NDR_FLOW_POOL_H
#define HFX_NDR_FLOW_POOL_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "ndr_vlan.h"
#define HFX_L7_FLOWS 8192u
#define HFX_FLOW_WAYS 8u
#define HFX_FLOW_BUCKETS (HFX_L7_FLOWS/HFX_FLOW_WAYS)
typedef struct {
    uint8_t ipver,ip[2][16];uint16_t port[2];
    HfxVlanDomain domain;
} HfxSessionKey;
static inline bool hfx_session_key_equal(const HfxSessionKey *a,const HfxSessionKey *b){
    return a->ipver==b->ipver&&hfx_vlan_equal(&a->domain,&b->domain)&&
        !memcmp(a->ip,b->ip,sizeof a->ip)&&!memcmp(a->port,b->port,sizeof a->port);
}
typedef struct {
    HfxSessionKey key;uint8_t protocol;bool used,closed;
    uint64_t id,first_ns,last_ns,packets[2],bytes[2];
} HfxFlow;
typedef enum {HFX_FLOW_HIT,HFX_FLOW_LATE,HFX_FLOW_NEW,HFX_FLOW_REUSE,HFX_FLOW_FULL} HfxFlowResult;
static inline uint64_t hfx_flow_idle(uint8_t p){
    return p==6?UINT64_C(120000000000):p==17?UINT64_C(60000000000):UINT64_C(10000000000);
}
static inline bool hfx_flow_expired(const HfxFlow *f,uint64_t t){
    return t>=f->last_ns && t-f->last_ns>hfx_flow_idle(f->protocol);
}
static inline size_t hfx_flow_second(uint64_t h,size_t first){
    h^=h>>30;h*=UINT64_C(0xbf58476d1ce4e5b9);h^=h>>27;
    h*=UINT64_C(0x94d049bb133111eb);h^=h>>31;
    return (first+1u+(size_t)(h%(HFX_FLOW_BUCKETS-1u)))%HFX_FLOW_BUCKETS;
}
/* Single writer per shard. Two buckets, at most 16 slots; no active eviction. */
static inline HfxFlowResult hfx_flow_put(HfxFlow *pool,uint64_t *next,const HfxSessionKey *key,
        uint8_t protocol,uint64_t hash,unsigned dir,uint64_t stamp,uint32_t wire){
    size_t b[2];b[0]=(size_t)(hash%HFX_FLOW_BUCKETS);b[1]=hfx_flow_second(hash,b[0]);
    HfxFlow *hit=NULL,*empty[2]={NULL,NULL},*expired=NULL;
    for(unsigned k=0;k<2;k++)for(unsigned i=0;i<HFX_FLOW_WAYS;i++){
        HfxFlow *f=&pool[b[k]*HFX_FLOW_WAYS+i];
        if(!f->used){if(!empty[k])empty[k]=f;continue;}
        if(f->protocol==protocol&&hfx_session_key_equal(&f->key,key))hit=f;
        if(hfx_flow_expired(f,stamp)&&(!expired||f->last_ns<expired->last_ns))expired=f;
    }
    if(hit&&!hfx_flow_expired(hit,stamp)){
        bool late=stamp<hit->last_ns;if(!late)hit->last_ns=stamp;
        hit->packets[dir]++;hit->bytes[dir]+=wire;return late?HFX_FLOW_LATE:HFX_FLOW_HIT;
    }
    HfxFlow *f=hit?hit:(empty[0]?empty[0]:empty[1]);
    if(!f)f=expired;
    if(!f||*next==UINT64_MAX)return HFX_FLOW_FULL;
    HfxFlowResult result=f->used?HFX_FLOW_REUSE:HFX_FLOW_NEW;
    memset(f,0,sizeof *f);f->used=true;f->key=*key;f->protocol=protocol;f->id=++*next;
    f->first_ns=f->last_ns=stamp;f->packets[dir]=1;f->bytes[dir]=wire;
    return result;
}
#endif
