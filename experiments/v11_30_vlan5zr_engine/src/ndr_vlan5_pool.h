/* VLAN.5f: extracted worker-owned spare exchange and generation-pinned pools.
 * Initialization/destruction require quiescence. One exclusive non-reentrant
 * ndr5_registered worker per ID; tokens never survive a pool lifetime.
 * All root/ndr5_node accesses are sequentially consistent. No runtime allocation.
 * This module is not yet the authoritative engine alarm/proof state. */
#ifndef NDR_VLAN5_POOL_H
#define NDR_VLAN5_POOL_H
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "ndr_arena_ref.h"
#define ndr5_W 32u
#define ndr5_WAYS 8u
#define ndr5_KW 6u
#define ndr5_HW 5u
#define ndr5_MASK UINT64_C(65535)
#define ndr5_VMAX (UINT64_MAX>>16)
typedef _Atomic uint64_t ndr5_A64;
typedef struct {unsigned roots,words; HfxArena arena; size_t root_off,node_off; unsigned spare[ndr5_W];} ndr5_Arena;
typedef enum {ndr5_OK,ndr5_FULL,ndr5_STALE,ndr5_UNCHANGED,ndr5_EXHAUSTED,ndr5_MISSING,ndr5_INVALID,ndr5_NOMEM,ndr5_UNSUPPORTED} ndr5_Status;
typedef struct {uint64_t w[ndr5_KW];} ndr5_Key;
typedef struct {unsigned slot; uint64_t generation;} ndr5_Ref;
static inline void ndr5_destroy(ndr5_Arena *a){if(a){hfx_arena_end(&a->arena);*a=(ndr5_Arena){0};}}
static inline ndr5_A64 *ndr5_roots(const ndr5_Arena *a){return (ndr5_A64 *)(a->arena.base+a->root_off);}
static inline ndr5_A64 *ndr5_nodes(const ndr5_Arena *a){return (ndr5_A64 *)(a->arena.base+a->node_off);}
static inline ndr5_A64 *ndr5_node(ndr5_Arena *a,unsigned i){return ndr5_nodes(a)+(size_t)i*a->words;}
static inline uint64_t ndr5_read_state(ndr5_Arena *a,unsigned r,uint64_t *v){
    for(;;){uint64_t old=atomic_load(&ndr5_roots(a)[r]);ndr5_A64 *n=ndr5_node(a,(unsigned)(old&ndr5_MASK));
        for(unsigned j=0;j<a->words;j++)v[j]=atomic_load(&n[j]);
        if(atomic_load(&ndr5_roots(a)[r])==old)return old;
    }
}
/* One exclusively ndr5_registered, non-reentrant worker owns one spare per arena.
 * A successful CAS swaps ownership of the detached ndr5_node into that spare.
 * All words are SC atomics; readers validate a never-repeating root version. */
static inline bool ndr5_publish(ndr5_Arena *a,unsigned r,unsigned worker,uint64_t old,const uint64_t *v){
    unsigned s=a->spare[worker];ndr5_A64 *n=ndr5_node(a,s);
    for(unsigned j=0;j<a->words;j++)atomic_store(&n[j],v[j]);
    uint64_t next=(((old>>16)+1)<<16)|s;
    if(!atomic_compare_exchange_strong(&ndr5_roots(a)[r],&old,next))return false;
    a->spare[worker]=(unsigned)(old&ndr5_MASK);return true;
}
static inline uint64_t ndr5_be64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x=(x<<8)|p[i];return x;}
/* Exact namespace, ordered TPID/VID, address and service identity; PCP/DEI excluded. */
static inline bool ndr5_target_key(ndr5_Key *k,uint64_t ns,unsigned tags,const uint16_t *tpid,const uint16_t *tci,const uint8_t ip[16],unsigned ver,unsigned proto,unsigned kind,unsigned port){
    if(!k||!ip||(tags&&(!tpid||!tci))||tags>4||(ver!=4&&ver!=6)||proto>255||kind<1||kind>3||port>65535)return false;
    memset(k,0,sizeof *k);k->w[0]=ns;
    for(unsigned i=0;i<tags;i++){
        unsigned vid=tci[i]&4095u;
        if((tpid[i]!=0x8100&&tpid[i]!=0x88a8&&tpid[i]!=0x9100)||vid==4095)return false;
        k->w[1+i/2]|=((uint64_t)tpid[i]<<16|vid)<<(32*(i%2));
    }
    uint8_t addr[16]={0};memcpy(addr,ip,ver==4?4:16);k->w[3]=ndr5_be64(addr);k->w[4]=ndr5_be64(addr+8);
    k->w[5]=tags|((uint64_t)ver<<8)|((uint64_t)proto<<16)|((uint64_t)kind<<24)|((uint64_t)port<<32);return true;
}
static inline bool ndr5_source_key(ndr5_Key *out,ndr5_Ref t,const uint8_t ip[16],unsigned ver,unsigned proto,unsigned port){
    if(!out||!ip||(ver!=4&&ver!=6)||proto>255||port>65535||!t.generation)return false;
    uint8_t addr[16]={0};memcpy(addr,ip,ver==4?4:16);
    *out=(ndr5_Key){{t.slot,t.generation,ndr5_be64(addr),ndr5_be64(addr+8),ver|((uint64_t)proto<<8)|((uint64_t)port<<16),0}};return true;
}
static inline unsigned ndr5_bucket(ndr5_Arena *a,ndr5_Key k){uint64_t h=UINT64_C(14695981039346656037);for(unsigned j=0;j<ndr5_KW;j++)for(unsigned i=0;i<8;i++){h^=(uint8_t)(k.w[j]>>(8*i));h*=UINT64_C(1099511628211);}return (unsigned)(h%a->roots);}
enum {ndr5_LAST,ndr5_EPOCH,ndr5_ACTIVE,ndr5_COUNT,ndr5_BYTES};
typedef enum {ndr5_OPEN,ndr5_OBSERVE,ndr5_RECOVER,ndr5_ADD} ndr5_Op;
#define ndr5_SW (ndr5_KW+3u)
#define ndr5_EW 6u
#define ndr5_TARGET_TTL UINT64_C(617000000000)
#define ndr5_SOURCE_TTL UINT64_C(60000000000)
#define ndr5_SG ndr5_KW
#define ndr5_SP (ndr5_KW+1u)
#define ndr5_SL (ndr5_KW+2u)
#define ndr5_HG 5u
struct ndr5_Pool;
typedef struct {struct ndr5_Pool *pool; ndr5_Ref r; unsigned worker; uint64_t serial;} ndr5_Token;
typedef struct {ndr5_Ref r; uint64_t serial; bool held;} ndr5_Held;
typedef struct ndr5_Pool {ndr5_Arena structural,hot; unsigned stride; uint64_t ttl; ndr5_Held held[ndr5_W];} ndr5_Pool;
static inline bool ndr5_valid(ndr5_Pool *p,unsigned worker,ndr5_Token t){
    if(!p||worker>=ndr5_W||t.worker!=worker||t.pool!=p||!t.serial)return false;
    ndr5_Held *h=&p->held[worker];return h->held&&h->serial==t.serial&&h->r.slot==t.r.slot&&h->r.generation==t.r.generation;
}
/* Caller has a stable structural snapshot with zero pins for this way.
 * A new pin changes the ndr5_bucket root. Any concurrent hot write requires a
 * pin, so the final structural CAS invalidates stale eligibility decisions. */
static inline bool ndr5_recyclable(ndr5_Pool *p,unsigned slot,const uint64_t *way,uint64_t ns){
    if(!way[ndr5_SG]||way[ndr5_SP]||way[ndr5_SG]==UINT64_MAX)return false;
    uint64_t latest=way[ndr5_SL],v[ndr5_EW];
    for(unsigned j=0;j<p->stride;j++){
        ndr5_read_state(&p->hot,slot*p->stride+j,v);
        if(v[ndr5_HG]!=way[ndr5_SG])continue;
        if(v[ndr5_ACTIVE])return false;
        if(v[ndr5_LAST]>latest)latest=v[ndr5_LAST];
    }
    return ns>latest&&ns-latest>p->ttl;
}
static inline ndr5_Status ndr5_acquire(ndr5_Pool *p,unsigned worker,ndr5_Key k,uint64_t ns,bool create,bool refresh,ndr5_Token *out){
    if(!p||!out||worker>=ndr5_W||p->held[worker].held)return ndr5_STALE;
    ndr5_Held *held=&p->held[worker];if(held->serial==UINT64_MAX)return ndr5_EXHAUSTED;
    ndr5_Arena *a=&p->structural;unsigned b=ndr5_bucket(a,k);uint64_t v[ndr5_WAYS*ndr5_SW];
    for(;;){uint64_t root=ndr5_read_state(a,b,v);unsigned hit=ndr5_WAYS,empty=ndr5_WAYS,old=ndr5_WAYS;
        for(unsigned j=0;j<ndr5_WAYS;j++){
            uint64_t *x=v+j*ndr5_SW;
            if(x[ndr5_SG]&&!memcmp(x,k.w,sizeof k.w)){hit=j;break;}
            if(!x[ndr5_SG]&&empty==ndr5_WAYS)empty=j;
        }
        if(hit==ndr5_WAYS&&!create)return ndr5_MISSING;
        if(hit==ndr5_WAYS&&empty==ndr5_WAYS)for(unsigned j=0;j<ndr5_WAYS;j++)if(ndr5_recyclable(p,b*ndr5_WAYS+j,v+j*ndr5_SW,ns)){old=j;break;}
        unsigned way=hit!=ndr5_WAYS?hit:empty!=ndr5_WAYS?empty:old;
        if(way==ndr5_WAYS){if(atomic_load(&ndr5_roots(a)[b])!=root)continue;return ndr5_FULL;}
        /* Reserve one structural version for each outstanding pin ndr5_release,
         * plus two for this acquisition and its ndr5_release. Fail closed near wrap. */
        uint64_t pins=0;for(unsigned j=0;j<ndr5_WAYS;j++)pins+=(unsigned)__builtin_popcountll(v[j*ndr5_SW+ndr5_SP]);
        if(ndr5_VMAX-(root>>16)<pins+2)return ndr5_EXHAUSTED;
        uint64_t *x=v+way*ndr5_SW,bit=UINT64_C(1)<<worker;
        if(hit==ndr5_WAYS){uint64_t gen=x[ndr5_SG]+1;memset(x,0,ndr5_SW*sizeof *x);memcpy(x,k.w,sizeof k.w);x[ndr5_SG]=gen;}
        if(x[ndr5_SP]&bit)return ndr5_STALE;
        x[ndr5_SP]|=bit;if((refresh||hit==ndr5_WAYS)&&ns>x[ndr5_SL])x[ndr5_SL]=ns;
        if(ndr5_publish(a,b,worker,root,v)){
            held->r=(ndr5_Ref){b*ndr5_WAYS+way,x[ndr5_SG]};held->held=true;held->serial++;
            *out=(ndr5_Token){p,held->r,worker,held->serial};return ndr5_OK;
        }
    }
}
static inline ndr5_Status ndr5_release(ndr5_Pool *p,unsigned worker,ndr5_Token t){
    if(!ndr5_valid(p,worker,t))return ndr5_STALE;
    ndr5_Arena *a=&p->structural;unsigned b=t.r.slot/ndr5_WAYS,way=t.r.slot%ndr5_WAYS;uint64_t v[ndr5_WAYS*ndr5_SW];
    for(;;){uint64_t root=ndr5_read_state(a,b,v),*x=v+way*ndr5_SW,bit=UINT64_C(1)<<worker;
        if(x[ndr5_SG]!=t.r.generation||!(x[ndr5_SP]&bit)||(root>>16)==ndr5_VMAX)return ndr5_STALE;
        x[ndr5_SP]&=~bit;
        if(ndr5_publish(a,b,worker,root,v)){p->held[worker].held=false;return ndr5_OK;}
    }
}
/* Lazy generation reset. No former-generation writer survives the structural
 * handoff: ndr5_release ends the sole worker token and recycling requires no pins.
 * A new generation begins with zero state, not the previous alarm/counters. */
static inline ndr5_Status ndr5_operate(ndr5_Pool *p,unsigned worker,ndr5_Token t,unsigned vector,ndr5_Op op,uint64_t epoch,uint64_t ns,uint64_t gap,uint64_t bytes){
    if(!ndr5_valid(p,worker,t)||vector>=p->stride||(op==ndr5_ADD?p->stride!=1:p->stride!=3))return ndr5_STALE;
    ndr5_Arena *a=&p->hot;unsigned i=t.r.slot*p->stride+vector;uint64_t v[ndr5_EW];
    for(;;){uint64_t root=ndr5_read_state(a,i,v);
        if(v[ndr5_HG]>t.r.generation)return ndr5_STALE;
        if(v[ndr5_HG]<t.r.generation){memset(v,0,sizeof v);v[ndr5_HG]=t.r.generation;}
        if(op!=ndr5_ADD&&v[ndr5_EPOCH]!=epoch)return ndr5_STALE;
        if(op==ndr5_OPEN){if(v[ndr5_ACTIVE]||ns<v[ndr5_LAST])return ndr5_STALE;if(v[ndr5_EPOCH]==UINT64_MAX)return ndr5_EXHAUSTED;v[ndr5_EPOCH]++;v[ndr5_ACTIVE]=1;v[ndr5_LAST]=ns;}
        else if(op==ndr5_RECOVER){if(!v[ndr5_ACTIVE])return ndr5_STALE;if(ns<=v[ndr5_LAST]||ns-v[ndr5_LAST]<=gap)return ndr5_UNCHANGED;v[ndr5_ACTIVE]=0;}
        else if(op==ndr5_OBSERVE){if(!v[ndr5_ACTIVE])return ndr5_STALE;if(ns<=v[ndr5_LAST])return ndr5_UNCHANGED;v[ndr5_LAST]=ns;}
        else if(op==ndr5_ADD){if(v[ndr5_COUNT]==UINT64_MAX||UINT64_MAX-v[ndr5_BYTES]<bytes)return ndr5_EXHAUSTED;v[ndr5_COUNT]++;v[ndr5_BYTES]+=bytes;if(ns>v[ndr5_LAST])v[ndr5_LAST]=ns;}
        else return ndr5_STALE;
        if((root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
        if(ndr5_publish(a,i,worker,root,v))return ndr5_OK;
    }
}
static inline ndr5_Status ndr5_inspect(ndr5_Pool *p,unsigned worker,ndr5_Token t,unsigned vector,uint64_t v[ndr5_EW]){
    if(!v||!ndr5_valid(p,worker,t)||vector>=p->stride)return ndr5_STALE;
    ndr5_read_state(&p->hot,t.r.slot*p->stride+vector,v);
    if(v[ndr5_HG]!=t.r.generation){memset(v,0,ndr5_EW*sizeof *v);v[ndr5_HG]=t.r.generation;}
    return ndr5_OK;
}
typedef struct {ndr5_Pool target,source; atomic_bool ndr5_registered[ndr5_W];} ndr5_Pair;
/* Root and node arrays share one allocation, with immutable typed offsets.
 * Workers keep the existing spare node indices. No atomic record relocation. */
static inline bool ndr5_layout(unsigned roots,unsigned words,size_t *ro,size_t *no,size_t *end){
    if(!roots||roots>ndr5_MASK+1-ndr5_W||!words||words>ndr5_WAYS*ndr5_SW)return false;
    *end=_Alignof(max_align_t);
    return hfx_arena_place(end,roots,sizeof(ndr5_A64),_Alignof(ndr5_A64),ro)&&
        hfx_arena_place(end,(size_t)(roots+ndr5_W)*words,sizeof(ndr5_A64),_Alignof(ndr5_A64),no);
}
static inline bool ndr5_layout_valid(const ndr5_Arena *a){
    size_t ro,no,end;
    return a&&ndr5_layout(a->roots,a->words,&ro,&no,&end)&&a->root_off==ro&&a->node_off==no&&a->arena.bytes==end&&
        hfx_arena_range(&a->arena,ro,(size_t)a->roots*sizeof(ndr5_A64),_Alignof(ndr5_A64));
}
static inline ndr5_Status ndr5_arena_init(ndr5_Arena *a,unsigned roots,unsigned words){
    size_t ro,no,end;
    if(!a||!ndr5_layout(roots,words,&ro,&no,&end))return ndr5_INVALID;
    /* The original initializer accepts a fresh uninitialized descriptor. */
    *a=(ndr5_Arena){0};
    if(!hfx_arena_init(&a->arena,1,end))return ndr5_NOMEM;
    a->roots=roots;a->words=words;a->root_off=ro;a->node_off=no;
    ndr5_A64 *r=ndr5_roots(a),*n=ndr5_nodes(a);
    for(unsigned i=0;i<roots;i++)atomic_init(&r[i],i);
    for(size_t i=0;i<(size_t)(roots+ndr5_W)*words;i++)atomic_init(&n[i],0);
    for(unsigned i=0;i<ndr5_W;i++)a->spare[i]=roots+i;
    if(!atomic_is_lock_free(r)||!atomic_is_lock_free(n)){ndr5_destroy(a);return ndr5_UNSUPPORTED;}
    return ndr5_OK;
}
static inline ndr5_Status ndr5_pool_init(ndr5_Pool *p,unsigned buckets,unsigned stride){
    if(!p||(stride!=1&&stride!=3)||!buckets||buckets>(ndr5_MASK+1-ndr5_W)/(ndr5_WAYS*stride))return ndr5_INVALID;
    memset(p,0,sizeof *p);p->stride=stride;p->ttl=stride==3?ndr5_TARGET_TTL:ndr5_SOURCE_TTL;
    ndr5_Status s=ndr5_arena_init(&p->structural,buckets,ndr5_WAYS*ndr5_SW);if(s!=ndr5_OK)return s;
    s=ndr5_arena_init(&p->hot,buckets*ndr5_WAYS*stride,ndr5_EW);
    if(s!=ndr5_OK){ndr5_destroy(&p->structural);memset(p,0,sizeof *p);}return s;
}
static inline void ndr5_pool_end(ndr5_Pool *p){ndr5_destroy(&p->structural);ndr5_destroy(&p->hot);memset(p,0,sizeof *p);}
static inline ndr5_Status ndr5_pair_init(ndr5_Pair *p,unsigned buckets){
    if(!p)return ndr5_INVALID;
    ndr5_Status s=ndr5_pool_init(&p->target,buckets,3);if(s!=ndr5_OK)return s;
    s=ndr5_pool_init(&p->source,buckets,1);if(s!=ndr5_OK){ndr5_pool_end(&p->target);return s;}
    for(unsigned i=0;i<ndr5_W;i++)atomic_init(&p->ndr5_registered[i],false);
    return ndr5_OK;
}
static inline bool ndr5_registered(ndr5_Pair *p,unsigned w){return p&&w<ndr5_W&&atomic_load(&p->ndr5_registered[w]);}
static inline bool ndr5_register_worker(ndr5_Pair *p,unsigned w){if(!p||w>=ndr5_W)return false;bool no=false;return atomic_compare_exchange_strong(&p->ndr5_registered[w],&no,true);}
static inline ndr5_Status ndr5_unregister_worker(ndr5_Pair *p,unsigned w){
    if(!ndr5_registered(p,w)||p->target.held[w].held||p->source.held[w].held)return ndr5_STALE;
    atomic_store(&p->ndr5_registered[w],false);return ndr5_OK;
}
static inline ndr5_Status ndr5_pair_end(ndr5_Pair *p){
    if(!p)return ndr5_INVALID;
    for(unsigned w=0;w<ndr5_W;w++)if(ndr5_registered(p,w)||p->target.held[w].held||p->source.held[w].held)return ndr5_STALE;
    ndr5_pool_end(&p->target);ndr5_pool_end(&p->source);return ndr5_OK;
}
static inline ndr5_Status ndr5_target_acquire(ndr5_Pair *p,unsigned w,ndr5_Key k,uint64_t ns,ndr5_Token *out){
    if(!ndr5_registered(p,w))return ndr5_STALE;
    return ndr5_acquire(&p->target,w,k,ns,true,true,out);
}
/* Lookup is non-creating and does not refresh structural TTL. */
static inline ndr5_Status ndr5_target_find(ndr5_Pair *p,unsigned w,ndr5_Key k,ndr5_Token *out){
    if(!ndr5_registered(p,w))return ndr5_STALE;
    return ndr5_acquire(&p->target,w,k,0,false,false,out);
}
static inline ndr5_Status ndr5_target_release(ndr5_Pair *p,unsigned w,ndr5_Token t){
    if(!ndr5_registered(p,w)||p->source.held[w].held)return ndr5_STALE;
    return ndr5_release(&p->target,w,t);
}
static inline ndr5_Status ndr5_source_acquire(ndr5_Pair *p,unsigned w,ndr5_Token target,const uint8_t ip[16],unsigned ver,unsigned proto,unsigned port,uint64_t ns,ndr5_Token *out){
    if(!ndr5_registered(p,w)||!ndr5_valid(&p->target,w,target))return ndr5_STALE;
    ndr5_Key k;if(!ndr5_source_key(&k,target.r,ip,ver,proto,port))return ndr5_INVALID;
    return ndr5_acquire(&p->source,w,k,ns,true,true,out);
}
static inline ndr5_Status ndr5_source_add(ndr5_Pair *p,unsigned w,ndr5_Token target,ndr5_Token source,uint64_t ns,uint64_t bytes){
    if(!ndr5_registered(p,w)||!ndr5_valid(&p->target,w,target))return ndr5_STALE;
    return ndr5_operate(&p->source,w,source,0,ndr5_ADD,0,ns,0,bytes);
}
static inline ndr5_Status ndr5_source_release(ndr5_Pair *p,unsigned w,ndr5_Token source){
    if(!ndr5_registered(p,w))return ndr5_STALE;
    return ndr5_release(&p->source,w,source);
}
#endif
