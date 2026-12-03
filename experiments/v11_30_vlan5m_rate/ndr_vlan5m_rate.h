#ifndef NDR_VLAN5M_RATE_H
#define NDR_VLAN5M_RATE_H
/* Experimental shard-wide atomic publication; not engine integration. */
#include "ndr_vlan5k_rate.h"
enum { M_WAYS=8,M_CHOICES=8,M_BUCKETS=256,M_SLOTS=M_WAYS*M_BUCKETS,M_GEN=K_WORDS,M_STRIDE=K_WORDS+1,M_WORDS=1+M_SLOTS*M_STRIDE };
#define M_TTL UINT64_C(617)
typedef struct {KRate rate;uint64_t gen;unsigned slot;bool recycled;} MResult;
static inline uint64_t m_mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static inline uint64_t m_hash(ndr5_Key k,unsigned vec){uint64_t h=m_mix(vec+1);for(unsigned i=0;i<ndr5_KW;i++)h=m_mix(h^m_mix(k.w[i]+i));return h;}
/* Separate initializer: baseline arena restricts snapshot size to 72 words. */
static inline ndr5_Status m_init(ndr5_Arena *a,unsigned shards){
 if(!a||!shards||shards>16)return ndr5_INVALID;
 memset(a,0,sizeof *a);a->roots=shards;a->words=M_WORDS;
 a->root=calloc(shards,sizeof *a->root);a->ndr5_node=calloc((size_t)(shards+ndr5_W)*M_WORDS,sizeof *a->ndr5_node);
 if(!a->root||!a->ndr5_node){ndr5_destroy(a);memset(a,0,sizeof *a);return ndr5_NOMEM;}
 for(unsigned i=0;i<shards;i++)atomic_init(&a->root[i],i);
 for(size_t i=0;i<(size_t)(shards+ndr5_W)*M_WORDS;i++)atomic_init(&a->ndr5_node[i],0);
 for(unsigned i=0;i<ndr5_W;i++)a->spare[i]=shards+i;
 if(!atomic_is_lock_free(a->root)||!atomic_is_lock_free(a->ndr5_node)){ndr5_destroy(a);memset(a,0,sizeof *a);return ndr5_UNSUPPORTED;}
 return ndr5_OK;
}
static inline ndr5_Status m_update(ndr5_Arena *a,unsigned w,ndr5_Key key,unsigned vec,uint64_t sec,bool qualifies,uint32_t units,uint32_t peer,bool ack,MResult *out,uint64_t *retries){
 if(!a||!a->root||a->words!=M_WORDS||w>=ndr5_W||vec>=3||!out||!retries)return ndr5_INVALID;
 if(sec>UINT32_MAX)return ndr5_UNCHANGED;
 uint64_t h=m_hash(key,vec);unsigned shard=(unsigned)(h%a->roots),choices[M_CHOICES];
 for(unsigned j=0;j<M_CHOICES;j++)choices[j]=(unsigned)(m_mix(h+UINT64_C(0x9e3779b97f4a7c15)*(j+1))%M_BUCKETS);
 for(;;){uint64_t v[M_WORDS],root=ndr5_read_state(a,shard,v),water=v[0];unsigned hit=M_SLOTS,best=M_SLOTS,min_live=M_WAYS+1;
  if(water>sec&&water-sec>M_TTL)return ndr5_UNCHANGED;
  for(unsigned j=0;j<M_CHOICES;j++){unsigned live=0,empty=M_SLOTS,old=M_SLOTS;
   for(unsigned k=0;k<M_WAYS;k++){unsigned slot=choices[j]*M_WAYS+k;uint64_t *x=v+1+slot*M_STRIDE;
    if(x[K_USED]==vec+1u&&!memcmp(x,key.w,sizeof key.w))hit=slot;
    if(!x[K_USED]){if(empty==M_SLOTS)empty=slot;continue;}
    if(x[M_GEN]!=UINT64_MAX&&sec>x[K_SEC]&&sec-x[K_SEC]>M_TTL){if(old==M_SLOTS||x[K_SEC]<v[1+old*M_STRIDE+K_SEC])old=slot;continue;}live++;
   }
   unsigned candidate=empty!=M_SLOTS?empty:old;
   if(candidate!=M_SLOTS&&live<min_live){min_live=live;best=candidate;}
  }
  if(hit==M_SLOTS&&sec<water)return ndr5_UNCHANGED;
  unsigned slot=hit!=M_SLOTS?hit:best;if(slot==M_SLOTS)return ndr5_FULL;
  uint64_t *x=v+1+slot*M_STRIDE;bool recycled=hit==M_SLOTS&&x[K_USED];
  if(hit==M_SLOTS){uint64_t gen=x[M_GEN];if(gen==UINT64_MAX)return ndr5_EXHAUSTED;memset(x,0,M_STRIDE*sizeof *x);memcpy(x,key.w,sizeof key.w);x[K_USED]=vec+1u;x[M_GEN]=gen+1;}
  if(sec<x[K_SEC])return ndr5_UNCHANGED;
  if(sec!=x[K_SEC]){x[K_SEC]=sec;for(unsigned j=K_RATE;j<K_WORDS;j++)x[j]=0;}
  if(x[K_ALL]>=UINT32_MAX||x[K_RATE]>UINT32_MAX-(unsigned)qualifies||x[K_WIRE64]>UINT32_MAX-units||x[K_ACK]>UINT32_MAX-(unsigned)ack||(root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
  x[K_ALL]++;x[K_RATE]+=qualifies;x[K_WIRE64]+=units;x[K_PEERS]|=peer;x[K_ACK]+=ack;if(sec>water)v[0]=sec;
  if(ndr5_publish(a,shard,w,root,v)){memcpy(out->rate.v,x,sizeof out->rate.v);out->gen=x[M_GEN];out->slot=shard*M_SLOTS+slot;out->recycled=recycled;return ndr5_OK;}
  if(*retries!=UINT64_MAX)(*retries)++;
 }
}
#endif
