/* One CAS publishes exact rate-key admission and all five evidence signals.
 * No writing sentinel, no partial key, no hot allocation. A full table fails
 * explicitly; no rate entry recycling in this checkpoint. Include after pool. */
#ifndef NDR_VLAN5K_RATE_H
#define NDR_VLAN5K_RATE_H
#include "ndr_vlan5_pool.h"
enum { K_USED=ndr5_KW,K_SEC,K_RATE,K_ALL,K_WIRE64,K_PEERS,K_ACK,K_WORDS };
typedef struct {uint64_t v[K_WORDS];} KRate;
static inline ndr5_Status k_rate_update(ndr5_Arena *a,unsigned w,ndr5_Key key,unsigned vec,uint64_t sec,bool qualifies,uint32_t units,uint32_t peer,bool ack,KRate *out,uint64_t *retries){
    if(!a||!a->arena.base||a->words!=K_WORDS||w>=ndr5_W||vec>=3||!out||!retries)return ndr5_INVALID;
    if(sec>UINT32_MAX)return ndr5_UNCHANGED;
    unsigned pos=ndr5_bucket(a,key);
    for(unsigned n=0;n<a->roots;n++,pos=(pos+1u)%a->roots){
        for(;;){KRate r;uint64_t root=ndr5_read_state(a,pos,r.v),*v=r.v;
            if(v[K_USED]&&(v[K_USED]!=vec+1u||memcmp(v,key.w,sizeof key.w)))break;
            if(v[K_USED]&&sec<v[K_SEC])return ndr5_UNCHANGED;
            if(!v[K_USED]){memcpy(v,key.w,sizeof key.w);v[K_USED]=vec+1u;}
            if(sec!=v[K_SEC]){v[K_SEC]=sec;for(unsigned j=K_RATE;j<K_WORDS;j++)v[j]=0;}
            if(v[K_ALL]>=UINT32_MAX||v[K_RATE]>UINT32_MAX-(unsigned)qualifies||v[K_WIRE64]>UINT32_MAX-units||v[K_ACK]>UINT32_MAX-(unsigned)ack||(root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
            v[K_ALL]++;v[K_RATE]+=qualifies;v[K_WIRE64]+=units;v[K_PEERS]|=peer;v[K_ACK]+=ack;
            if(ndr5_publish(a,pos,w,root,v)){*out=r;return ndr5_OK;}
            if(*retries!=UINT64_MAX)(*retries)++;
            /* Retry the same slot after a failed CAS, not the next slot.
             * Otherwise two first-use writers could create duplicate keys. */
        }
    }
    return ndr5_FULL;
}
static inline ndr5_Status k_rate_find(ndr5_Arena *a,ndr5_Key key,unsigned vec,KRate *out){
    if(!a||!a->arena.base||a->words!=K_WORDS||!out||vec>=3)return ndr5_INVALID;
    unsigned pos=ndr5_bucket(a,key);
    for(unsigned n=0;n<a->roots;n++,pos=(pos+1u)%a->roots){
        ndr5_read_state(a,pos,out->v);
        if(!out->v[K_USED])return ndr5_MISSING;
        if(out->v[K_USED]==vec+1u&&!memcmp(out->v,key.w,sizeof key.w))return ndr5_OK;
    }
    return ndr5_MISSING;
}
#endif
