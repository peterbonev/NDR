#ifndef NDR_VLAN5O_H
#define NDR_VLAN5O_H
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
/* Standalone C11 candidate. One exclusive, non-reentrant owner per worker ID.
 * Quiescent init/end; no allocations after init. SC versioned spare exchange. */
enum {N_W=32,N_WAYS=8,N_CHOICES=8,N_BUCKETS=256,N_SLOTS=2048,N_D=9,N_H=8,N_DWORDS=1+N_SLOTS};
#define N_TTL UINT64_C(617)
#define N_MASK UINT64_C(65535)
#define N_VMAX (UINT64_MAX>>16)
typedef _Atomic uint64_t NAtomic;
typedef struct {unsigned roots,words;NAtomic *root,*node;unsigned spare[N_W];} NArena;
typedef struct {uint64_t w[6];} NKey;
typedef struct {NArena dir,hot; NAtomic *keys; unsigned key_spare[N_W]; NAtomic leases[N_W];} NPool;
typedef struct {unsigned worker;uint64_t lease;} OWorker;
typedef struct {unsigned slot;uint64_t gen,admitted;} NToken;
typedef enum {N_OK,N_FULL,N_LATE,N_STALE,N_EXHAUSTED,N_INVALID} NStatus;
typedef struct {uint64_t v[N_H];} NRate;
enum {H_GEN,H_CLOSED,H_SEC,H_ALL,H_RATE,H_UNITS,H_PEERS,H_ACK};
enum {D_USED=6,D_GEN,D_SEC};
static inline void n_end_arena(NArena *a){free(a->root);free(a->node);memset(a,0,sizeof *a);}
static inline bool n_init_arena(NArena *a,unsigned roots,unsigned words){memset(a,0,sizeof *a);if(!roots||roots>65536-N_W)return false;a->roots=roots;a->words=words;a->root=calloc(roots,sizeof *a->root);a->node=calloc((size_t)(roots+N_W)*words,sizeof *a->node);if(!a->root||!a->node){n_end_arena(a);return false;}for(unsigned i=0;i<roots;i++)atomic_init(a->root+i,i);for(size_t i=0;i<(size_t)(roots+N_W)*words;i++)atomic_init(a->node+i,0);for(unsigned i=0;i<N_W;i++)a->spare[i]=roots+i;if(!atomic_is_lock_free(a->root)||!atomic_is_lock_free(a->node)){n_end_arena(a);return false;}return true;}
static inline NAtomic *n_node(NArena *a,uint64_t root){return a->node+(size_t)(root&N_MASK)*a->words;}
static inline uint64_t n_read(NArena *a,unsigned slot,uint64_t *v){for(;;){uint64_t r=atomic_load(a->root+slot);NAtomic *p=n_node(a,r);for(unsigned i=0;i<a->words;i++)v[i]=atomic_load(p+i);if(atomic_load(a->root+slot)==r)return r;}}
static inline bool n_publish(NArena *a,unsigned slot,unsigned w,uint64_t old,const uint64_t *v){unsigned s=a->spare[w];NAtomic *p=a->node+(size_t)s*a->words;for(unsigned i=0;i<a->words;i++)atomic_store(p+i,v[i]);uint64_t next=((old>>16)+1)*65536+s;if(!atomic_compare_exchange_strong(a->root+slot,&old,next))return false;a->spare[w]=(unsigned)(old&N_MASK);return true;}
static inline bool n_init(NPool *p,unsigned shards){
    memset(p,0,sizeof *p);
    if(!shards||shards>16||!n_init_arena(&p->dir,shards,N_DWORDS))return false;
    if(!n_init_arena(&p->hot,shards*N_SLOTS,N_H)){n_end_arena(&p->dir);return false;}
    unsigned slots=shards*N_SLOTS;
    p->keys=calloc((size_t)(slots+N_W)*N_D,sizeof *p->keys);
    if(!p->keys){n_end_arena(&p->dir);n_end_arena(&p->hot);return false;}
    for(size_t i=0;i<(size_t)(slots+N_W)*N_D;i++)atomic_init(p->keys+i,0);
    for(unsigned s=0;s<shards;s++)for(unsigned j=0;j<N_SLOTS;j++)atomic_store(n_node(&p->dir,s)+1+j,s*N_SLOTS+j);
    for(unsigned w=0;w<N_W;w++){p->key_spare[w]=slots+w;atomic_init(p->leases+w,0);}
    return true;
}
static inline void n_end(NPool *p){free(p->keys);p->keys=NULL;n_end_arena(&p->dir);n_end_arena(&p->hot);}
/* A lease has two low bits: inactive=0, idle=1, busy=2. Never wraps.
 * Lease scopes one pool lifetime. Init/end still require quiescence. */
static inline bool o_register(NPool *p,unsigned w,OWorker *out){
    if(!p||!p->keys||w>=N_W||!out)return false;
    uint64_t old=atomic_load(p->leases+w);
    if((old&3)||old>UINT64_MAX-5)return false;
    uint64_t next=old+5;
    if(!atomic_compare_exchange_strong(p->leases+w,&old,next))return false;
    *out=(OWorker){w,next};return true;
}
static inline bool o_enter(NPool *p,OWorker t){
    if(!p||!p->keys||t.worker>=N_W||(t.lease&3)!=1)return false;
    uint64_t old=t.lease;return atomic_compare_exchange_strong(p->leases+t.worker,&old,t.lease+1);
}
static inline void o_leave(NPool *p,OWorker t){atomic_store(p->leases+t.worker,t.lease);}
static inline bool o_unregister(NPool *p,OWorker t){
    if(!p||!p->keys||t.worker>=N_W||(t.lease&3)!=1)return false;
    uint64_t old=t.lease;return atomic_compare_exchange_strong(p->leases+t.worker,&old,t.lease-1);
}
static inline void o_key_read(NPool *p,unsigned i,uint64_t d[N_D]){for(unsigned j=0;j<N_D;j++)d[j]=atomic_load(p->keys+(size_t)i*N_D+j);}
static inline uint64_t n_mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static inline uint64_t n_hash(NKey k,unsigned vec){uint64_t h=n_mix(vec+1);for(unsigned i=0;i<6;i++)h=n_mix(h^n_mix(k.w[i]+i));return h;}
static inline unsigned n_choices(NPool *p,NKey k,unsigned vec,unsigned b[N_CHOICES]){uint64_t h=n_hash(k,vec);for(unsigned i=0;i<N_CHOICES;i++)b[i]=(unsigned)(n_mix(h+UINT64_C(0x9e3779b97f4a7c15)*(i+1))%N_BUCKETS);return (unsigned)(h%p->dir.roots);}
static inline bool n_match(const uint64_t *d,NKey k,unsigned vec){return d[D_USED]==vec+1u&&!memcmp(d,k.w,sizeof k.w);}
/* Read only candidate entries, not the entire directory snapshot. */
static inline bool n_find(NPool *p,NKey k,unsigned vec,NToken *t){
    unsigned b[N_CHOICES],s=n_choices(p,k,vec,b);NArena *a=&p->dir;
    for(;;){uint64_t root=atomic_load(a->root+s);NAtomic *v=n_node(a,root);bool hit=false;NToken tmp={0};
        for(unsigned i=0;i<N_CHOICES&&!hit;i++)for(unsigned j=0;j<N_WAYS;j++){
            unsigned z=b[i]*N_WAYS+j;unsigned ix=(unsigned)atomic_load(v+1+z);uint64_t d[N_D];
            o_key_read(p,ix,d);if(n_match(d,k,vec)){tmp=(NToken){s*N_SLOTS+z,d[D_GEN],d[D_SEC]};hit=true;break;}}
        if(atomic_load(a->root+s)!=root)continue;
        if(hit)*t=tmp;
        return hit;
    }
}
/* A stale directory token cannot mutate a closed or newer hot generation.
 * New generations lazily initialize only from zero or a closed predecessor. */
static inline NStatus n_hot(NPool *p,unsigned w,NToken t,uint64_t sec,bool qual,uint32_t units,uint32_t peer,bool ack,NRate *out){if(w>=N_W||t.slot>=p->hot.roots||!t.gen||sec>UINT32_MAX)return N_INVALID;if(sec<t.admitted)return N_LATE;for(;;){NRate r;uint64_t root=n_read(&p->hot,t.slot,r.v),*v=r.v;if(v[H_GEN]>t.gen||(v[H_GEN]==t.gen&&v[H_CLOSED]))return N_STALE;if(v[H_GEN]<t.gen){if(v[H_GEN]+1!=t.gen||(v[H_GEN]&&!v[H_CLOSED]))return N_STALE;memset(v,0,sizeof r.v);v[H_GEN]=t.gen;v[H_SEC]=t.admitted;}if(sec<v[H_SEC])return N_LATE;if(sec!=v[H_SEC]){v[H_SEC]=sec;for(unsigned i=H_ALL;i<N_H;i++)v[i]=0;}if(v[H_ALL]>=UINT32_MAX||v[H_RATE]>UINT32_MAX-(unsigned)qual||v[H_UNITS]>UINT32_MAX-units||v[H_ACK]>UINT32_MAX-(unsigned)ack||(root>>16)==N_VMAX)return N_EXHAUSTED;v[H_ALL]++;v[H_RATE]+=qual;v[H_UNITS]+=units;v[H_PEERS]|=peer;v[H_ACK]+=ack;if(n_publish(&p->hot,t.slot,w,root,v)){*out=r;return N_OK;}}}
/* A closed state is helpable: no worker owns retirement. A delayed closer
 * must compare the old generation, and replacement must honor close time. */
static inline NStatus n_close(NPool *p,unsigned w,NToken t,uint64_t sec){for(;;){uint64_t v[N_H],r=n_read(&p->hot,t.slot,v);if(v[H_GEN]>t.gen)return N_STALE;if(v[H_GEN]==t.gen&&v[H_CLOSED]){if(sec<v[H_CLOSED]-1)return N_LATE;return (r>>16)==N_VMAX?N_EXHAUSTED:N_OK;}if(v[H_GEN]<t.gen){if(v[H_GEN]+1!=t.gen||(v[H_GEN]&&!v[H_CLOSED]))return N_STALE;memset(v,0,sizeof v);v[H_GEN]=t.gen;v[H_SEC]=t.admitted;}if(sec<=v[H_SEC]||sec-v[H_SEC]<=N_TTL)return N_STALE;if((r>>16)==N_VMAX)return N_EXHAUSTED;v[H_CLOSED]=sec+1;if(n_publish(&p->hot,t.slot,w,r,v))return N_OK;}}
/* Structural snapshot only on miss or closed key. Placement chooses the least
 * occupied eligible bucket. An abandoned closed slot is available to helpers. */
static inline NStatus n_admit(NPool *p,unsigned w,NKey k,unsigned vec,uint64_t sec,NToken *out){
    unsigned b[N_CHOICES],s=n_choices(p,k,vec,b);
    for(;;){uint64_t v[N_DWORDS],root=n_read(&p->dir,s,v);unsigned hit=N_SLOTS,best=N_SLOTS,min=N_WAYS+1;
        uint64_t d[N_D];
        for(unsigned i=0;i<N_CHOICES;i++)for(unsigned j=0;j<N_WAYS;j++){unsigned z=b[i]*N_WAYS+j;o_key_read(p,(unsigned)v[1+z],d);if(n_match(d,k,vec))hit=z;}
        if(hit!=N_SLOTS){
            o_key_read(p,(unsigned)v[1+hit],d);
            if(atomic_load(p->dir.root+s)!=root)continue;
            NToken t={s*N_SLOTS+hit,d[D_GEN],d[D_SEC]};uint64_t h[N_H];n_read(&p->hot,t.slot,h);
            if(h[H_GEN]<=t.gen&&!(h[H_GEN]==t.gen&&h[H_CLOSED])){*out=t;return N_OK;}
            if(h[H_GEN]>t.gen)continue;
            if(sec<h[H_CLOSED]-1)return N_LATE;
            best=hit;
        }
        if(sec<v[0])return N_LATE;
        if(best==N_SLOTS){for(unsigned i=0;i<N_CHOICES;i++){
            unsigned count=0,empty=N_SLOTS,expired=N_SLOTS;
            for(unsigned j=0;j<N_WAYS;j++){unsigned z=b[i]*N_WAYS+j;o_key_read(p,(unsigned)v[1+z],d);
                if(!d[D_USED]){if(empty==N_SLOTS)empty=z;continue;}count++;if(d[D_GEN]==UINT64_MAX)continue;
                uint64_t h[N_H];n_read(&p->hot,s*N_SLOTS+z,h);uint64_t last=h[H_GEN]==d[D_GEN]?h[H_SEC]:d[D_SEC];
                if(h[H_GEN]>d[D_GEN])continue;
                if((h[H_GEN]==d[D_GEN]&&h[H_CLOSED])?sec>=h[H_CLOSED]-1:(sec>last&&sec-last>N_TTL)){if(expired==N_SLOTS)expired=z;}
            }
            unsigned cand=empty!=N_SLOTS?empty:expired;if(cand!=N_SLOTS&&count<min){min=count;best=cand;}
        }}
        if(best==N_SLOTS){if(atomic_load(p->dir.root+s)!=root)continue;return N_FULL;}
        unsigned oldkey=(unsigned)v[1+best];o_key_read(p,oldkey,d);
        if(atomic_load(p->dir.root+s)!=root)continue;
        if(d[D_GEN]==UINT64_MAX||(root>>16)==N_VMAX)return N_EXHAUSTED;
        if(d[D_USED]){NStatus close=n_close(p,w,(NToken){s*N_SLOTS+best,d[D_GEN],d[D_SEC]},sec);if(close==N_EXHAUSTED)return close;if(close!=N_OK)continue;}
        uint64_t gen=d[D_GEN]+1;memcpy(d,k.w,sizeof k.w);d[D_USED]=vec+1u;d[D_GEN]=gen;d[D_SEC]=sec;
        unsigned spare=p->key_spare[w];for(unsigned j=0;j<N_D;j++)atomic_store(p->keys+(size_t)spare*N_D+j,d[j]);
        v[1+best]=spare;if(sec>v[0])v[0]=sec;
        if(n_publish(&p->dir,s,w,root,v)){p->key_spare[w]=oldkey;*out=(NToken){s*N_SLOTS+best,gen,sec};return N_OK;}
    }
}
static inline NStatus n_update(NPool *p,unsigned w,NKey k,unsigned vec,uint64_t sec,bool qual,uint32_t units,uint32_t peer,bool ack,NRate *out){if(!p||!p->dir.root||w>=N_W||vec>=3||!out||sec>UINT32_MAX)return N_INVALID;for(;;){NToken t;if(n_find(p,k,vec,&t)){NStatus rc=n_hot(p,w,t,sec,qual,units,peer,ack,out);if(rc!=N_STALE)return rc;}NStatus rc=n_admit(p,w,k,vec,sec,&t);if(rc!=N_OK)return rc;rc=n_hot(p,w,t,sec,qual,units,peer,ack,out);if(rc!=N_STALE)return rc;}}
/* Public update surface. No raw generation token accepted from callers. */
static inline NStatus o_update(NPool *p,OWorker t,NKey k,unsigned vec,uint64_t sec,bool qual,uint32_t units,uint32_t peer,bool ack,NRate *out){
    if(!o_enter(p,t))return N_INVALID;
    NStatus rc=n_update(p,t.worker,k,vec,sec,qual,units,peer,ack,out);
    o_leave(p,t);return rc;
}
#endif
