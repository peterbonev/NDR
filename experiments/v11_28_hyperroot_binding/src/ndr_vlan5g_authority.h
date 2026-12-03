/* VLAN.5g staging authority: a single CAS publishes lifecycle, proof epoch and
 * current episode accounting. No legacy monitor mode or parallel proof flag.
 * Exclusive non-reentrant registered workers; initialization/teardown quiescent.
 * Proof verification itself remains external; do not wire unverified permits. */
#ifndef NDR_VLAN5G_AUTHORITY_H
#define NDR_VLAN5G_AUTHORITY_H
#include "ndr_vlan5_packet.h"
enum { G_LAST,G_EPOCH,G_ACTIVE,G_COUNT,G_BYTES,G_GEN,G_OPENED,G_CLOSED,
       G_PROVEN,G_HEADERS,G_FETCHED,G_SKIPPED,G_WORDS };
typedef struct { ndr5_Pair p; } Ndr5g;
typedef enum { G_OPEN,G_ACCOUNT,G_RECOVER,G_PROVE,G_REVOKE } GOp;
typedef struct { uint64_t v[G_WORDS]; } GState;
static inline ndr5_Status g_init(Ndr5g *g,unsigned buckets){
    if(!g)return ndr5_INVALID;
    ndr5_Status s=ndr5_pair_init(&g->p,buckets);if(s!=ndr5_OK)return s;
    ndr5_Arena *a=&g->p.target.hot;unsigned roots=a->roots;
    ndr5_destroy(a);memset(a,0,sizeof *a);s=ndr5_arena_init(a,roots,G_WORDS);
    if(s!=ndr5_OK){ndr5_pair_end(&g->p);return s;}return ndr5_OK;
}
static inline ndr5_Status g_end(Ndr5g *g){return g?ndr5_pair_end(&g->p):ndr5_INVALID;}
static inline bool g_register(Ndr5g *g,unsigned w){return g&&ndr5_register_worker(&g->p,w);}
static inline ndr5_Status g_unregister(Ndr5g *g,unsigned w){return g?ndr5_unregister_worker(&g->p,w):ndr5_INVALID;}
static inline bool g_recyclable(ndr5_Pool *p,unsigned slot,const uint64_t *way,uint64_t ns){
    if(!way[ndr5_SG]||way[ndr5_SP]||way[ndr5_SG]==UINT64_MAX)return false;
    uint64_t latest=way[ndr5_SL];GState s;
    for(unsigned j=0;j<3;j++){
        ndr5_read_state(&p->hot,slot*3+j,s.v);
        if(s.v[G_GEN]!=way[ndr5_SG])continue;
        if(s.v[G_ACTIVE])return false;
        if(s.v[G_LAST]>latest)latest=s.v[G_LAST];
    }
    return ns>latest&&ns-latest>p->ttl;
}
/* The target uses wider hot records than 5f. Never call ndr5_acquire or
 * ndr5_operate on this target: those routines assume six hot words. */
static inline ndr5_Status g_pin(Ndr5g *g,unsigned w,ndr5_Key k,uint64_t ns,bool create,ndr5_Token *out){
    if(!g||!out||!ndr5_registered(&g->p,w))return ndr5_STALE;
    ndr5_Pool *p=&g->p.target;ndr5_Held *h=&p->held[w];
    if(h->held)return ndr5_STALE;
    if(h->serial==UINT64_MAX)return ndr5_EXHAUSTED;
    ndr5_Arena *a=&p->structural;unsigned b=ndr5_bucket(a,k);uint64_t v[ndr5_WAYS*ndr5_SW];
    for(;;){uint64_t root=ndr5_read_state(a,b,v);unsigned hit=ndr5_WAYS,freeway=ndr5_WAYS,old=ndr5_WAYS;
        for(unsigned j=0;j<ndr5_WAYS;j++){uint64_t *x=v+j*ndr5_SW;
            if(x[ndr5_SG]&&!memcmp(x,k.w,sizeof k.w)){hit=j;break;}
            if(!x[ndr5_SG]&&freeway==ndr5_WAYS)freeway=j;}
        if(hit==ndr5_WAYS&&!create)return ndr5_MISSING;
        if(hit==ndr5_WAYS&&freeway==ndr5_WAYS)for(unsigned j=0;j<ndr5_WAYS;j++)if(g_recyclable(p,b*ndr5_WAYS+j,v+j*ndr5_SW,ns)){old=j;break;}
        unsigned way=hit!=ndr5_WAYS?hit:freeway!=ndr5_WAYS?freeway:old;
        if(way==ndr5_WAYS){if(atomic_load(&a->root[b])!=root)continue;return ndr5_FULL;}
        uint64_t pins=0;for(unsigned j=0;j<ndr5_WAYS;j++)pins+=(unsigned)__builtin_popcountll(v[j*ndr5_SW+ndr5_SP]);
        if(ndr5_VMAX-(root>>16)<pins+2)return ndr5_EXHAUSTED;
        uint64_t *x=v+way*ndr5_SW,bit=UINT64_C(1)<<w;
        if(hit==ndr5_WAYS){uint64_t gen=x[ndr5_SG]+1;memset(x,0,ndr5_SW*sizeof *x);memcpy(x,k.w,sizeof k.w);x[ndr5_SG]=gen;}
        if(x[ndr5_SP]&bit)return ndr5_STALE;
        x[ndr5_SP]|=bit;if(create&&ns>x[ndr5_SL])x[ndr5_SL]=ns;
        if(ndr5_publish(a,b,w,root,v)){h->r=(ndr5_Ref){b*ndr5_WAYS+way,x[ndr5_SG]};h->held=true;h->serial++;*out=(ndr5_Token){p,h->r,w,h->serial};return ndr5_OK;}
    }
}
static inline ndr5_Status g_unpin(Ndr5g *g,unsigned w,ndr5_Token t){return g?ndr5_target_release(&g->p,w,t):ndr5_INVALID;}
static inline bool g_valid(Ndr5g *g,unsigned w,ndr5_Token t,unsigned vec){return g&&vec<3&&ndr5_registered(&g->p,w)&&ndr5_valid(&g->p.target,w,t);}
static inline ndr5_Status g_read(Ndr5g *g,unsigned w,ndr5_Token t,unsigned vec,GState *s){
    if(!s||!g_valid(g,w,t,vec))return ndr5_STALE;
    ndr5_read_state(&g->p.target.hot,t.r.slot*3+vec,s->v);
    if(s->v[G_GEN]!=t.r.generation){memset(s,0,sizeof *s);s->v[G_GEN]=t.r.generation;}return ndr5_OK;
}
/* Account only against the exact observed generation/epoch. Recovery and
 * accounting race through one CAS; stale packets cannot reopen or alter an
 * episode. OPEN resets episode counters; durable history/export is separate. */
static inline ndr5_Status g_apply(Ndr5g *g,unsigned w,ndr5_Token t,unsigned vec,GOp op,uint64_t epoch,uint64_t ns,uint64_t gap,bool header,uint64_t wire,uint64_t captured,uint64_t fetched,GState *result){
    if(!g_valid(g,w,t,vec))return ndr5_STALE;
    if(op==G_ACCOUNT&&fetched>captured)return ndr5_INVALID;
    ndr5_Arena *a=&g->p.target.hot;unsigned i=t.r.slot*3+vec;GState s;
    for(;;){uint64_t root=ndr5_read_state(a,i,s.v),*v=s.v;
        if(v[G_GEN]>t.r.generation)return ndr5_STALE;
        if(v[G_GEN]<t.r.generation){memset(v,0,sizeof s.v);v[G_GEN]=t.r.generation;}
        if(v[G_EPOCH]!=epoch)return ndr5_STALE;
        if(op==G_OPEN){if(v[G_ACTIVE]||ns<v[G_LAST])return ndr5_STALE;
            if(epoch==UINT64_MAX)return ndr5_EXHAUSTED;
            memset(v,0,sizeof s.v);v[G_GEN]=t.r.generation;v[G_EPOCH]=epoch+1;v[G_ACTIVE]=1;v[G_LAST]=v[G_OPENED]=ns;
        }else if(op==G_ACCOUNT){if(!v[G_ACTIVE])return ndr5_STALE;
            if(v[G_COUNT]==UINT64_MAX||UINT64_MAX-v[G_BYTES]<wire||UINT64_MAX-v[G_FETCHED]<fetched||UINT64_MAX-v[G_SKIPPED]<captured-fetched||(header&&v[G_HEADERS]==UINT64_MAX))return ndr5_EXHAUSTED;
            v[G_COUNT]++;v[G_BYTES]+=wire;v[G_FETCHED]+=fetched;v[G_SKIPPED]+=captured-fetched;if(header)v[G_HEADERS]++;if(ns>v[G_LAST])v[G_LAST]=ns;
        }else if(op==G_RECOVER){if(!v[G_ACTIVE])return ndr5_STALE;
            if(ns<=v[G_LAST]||ns-v[G_LAST]<=gap)return ndr5_UNCHANGED;
            v[G_ACTIVE]=0;v[G_CLOSED]=v[G_LAST];v[G_PROVEN]=0;
        }else if(op==G_PROVE){/* Call only after external permit verification. */
            if(!v[G_ACTIVE]||!epoch)return ndr5_STALE;
            if(v[G_PROVEN]==epoch)return ndr5_UNCHANGED;
            v[G_PROVEN]=epoch;
        }else if(op==G_REVOKE){if(!v[G_ACTIVE]||!epoch||v[G_PROVEN]!=epoch)return ndr5_STALE;v[G_PROVEN]=0;
        }else return ndr5_INVALID;
        if((root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
        if(ndr5_publish(a,i,w,root,v)){if(result)*result=s;return ndr5_OK;}
    }
}
/* A read-before-fetch never admits or refreshes a target. A recovery wins
 * only if its snapshot is still current. Error means full read + loss report. */
static inline ndr5_Status g_before(Ndr5g *g,unsigned w,const PacketRecord *p,uint64_t ns,uint64_t gap,bool *header){
    if(!header)return ndr5_INVALID;
    *header=false;ndr5_Key k;unsigned vec;ndr5_Token t;GState s;
    if(!ndr5_packet_key(p,&k,&vec))return ndr5_INVALID;
    ndr5_Status rc=g_pin(g,w,k,0,false,&t);if(rc==ndr5_MISSING)return ndr5_OK;if(rc!=ndr5_OK)return rc;
    for(;;){rc=g_read(g,w,t,vec,&s);if(rc!=ndr5_OK||!s.v[G_ACTIVE])break;
        if(ns<=s.v[G_LAST]||ns-s.v[G_LAST]<=gap){*header=true;break;}
        rc=g_apply(g,w,t,vec,G_RECOVER,s.v[G_EPOCH],ns,gap,false,0,0,0,NULL);
        if(rc==ndr5_STALE||rc==ndr5_UNCHANGED)continue;
        break;
    }
    ndr5_Status end=g_unpin(g,w,t);return end==ndr5_OK?rc:end;
}
#endif
