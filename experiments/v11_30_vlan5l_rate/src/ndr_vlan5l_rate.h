/* Candidate: one atomic bucket publication; no tombstones or hot allocation.
 * Include the existing VLAN.5k pool/rate headers first. Exclusive worker IDs.
 * Bucket watermark is event time, not wall time. Missing late keys fail closed. */
#ifndef NDR_VLAN5L_RATE_H
#define NDR_VLAN5L_RATE_H
#include "ndr_vlan5k_rate.h"
enum { L_WAYS=4, L_GEN=K_WORDS, L_STRIDE=K_WORDS+1, L_WORDS=1+L_WAYS*L_STRIDE };
#define L_TTL UINT64_C(617)
typedef struct {KRate rate; uint64_t generation; unsigned slot; bool recycled;} LResult;
static inline ndr5_Status l_update(ndr5_Arena *a,unsigned w,ndr5_Key key,unsigned vec,uint64_t sec,bool qualifies,uint32_t units,uint32_t peer,bool ack,LResult *out,uint64_t *retries){
    if(!a||!a->root||a->words!=L_WORDS||w>=ndr5_W||vec>=3||!out||!retries)return ndr5_INVALID;
    if(sec>UINT32_MAX)return ndr5_UNCHANGED;
    unsigned b=ndr5_bucket(a,key);
    for(;;){uint64_t v[L_WORDS],root=ndr5_read_state(a,b,v),water=v[0];
        unsigned hit=L_WAYS,empty=L_WAYS,old=L_WAYS;
        if(water>sec&&water-sec>L_TTL)return ndr5_UNCHANGED;
        for(unsigned j=0;j<L_WAYS;j++){uint64_t *x=v+1+j*L_STRIDE;
            if(x[K_USED]==vec+1u&&!memcmp(x,key.w,sizeof key.w)){hit=j;break;}
            if(!x[K_USED]&&empty==L_WAYS)empty=j;
            if(x[K_USED]&&x[L_GEN]!=UINT64_MAX&&sec>x[K_SEC]&&sec-x[K_SEC]>L_TTL&&
                (old==L_WAYS||x[K_SEC]<v[1+old*L_STRIDE+K_SEC]))old=j;
        }
        if(hit==L_WAYS&&sec<water)return ndr5_UNCHANGED;
        unsigned way=hit!=L_WAYS?hit:empty!=L_WAYS?empty:old;
        if(way==L_WAYS)return ndr5_FULL;
        uint64_t *x=v+1+way*L_STRIDE;bool recycled=hit==L_WAYS&&x[K_USED];
        if(hit==L_WAYS){uint64_t gen=x[L_GEN];if(gen==UINT64_MAX)return ndr5_EXHAUSTED;memset(x,0,L_STRIDE*sizeof *x);memcpy(x,key.w,sizeof key.w);x[K_USED]=vec+1u;x[L_GEN]=gen+1;}
        if(sec<x[K_SEC])return ndr5_UNCHANGED;
        if(sec!=x[K_SEC]){x[K_SEC]=sec;for(unsigned j=K_RATE;j<K_WORDS;j++)x[j]=0;}
        if(x[K_ALL]>=UINT32_MAX||x[K_RATE]>UINT32_MAX-(unsigned)qualifies||x[K_WIRE64]>UINT32_MAX-units||x[K_ACK]>UINT32_MAX-(unsigned)ack||(root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
        x[K_ALL]++;x[K_RATE]+=qualifies;x[K_WIRE64]+=units;x[K_PEERS]|=peer;x[K_ACK]+=ack;if(sec>water)v[0]=sec;
        if(ndr5_publish(a,b,w,root,v)){memcpy(out->rate.v,x,sizeof out->rate.v);out->generation=x[L_GEN];out->slot=b*L_WAYS+way;out->recycled=recycled;return ndr5_OK;}
        if(*retries!=UINT64_MAX)(*retries)++;
    }
}
#endif
