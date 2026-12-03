#ifndef NDR_VLAN5N_H
#define NDR_VLAN5N_H
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
/* Standalone C11 candidate. One exclusive, non-reentrant owner per worker ID.
 * Quiescent init/end; no allocations after init. SC versioned spare exchange. */
enum {N_W=32,N_WAYS=8,N_CHOICES=8,N_BUCKETS=256,N_SLOTS=2048,N_D=9,N_H=8,N_DWORDS=1+N_SLOTS*N_D};
#define N_TTL UINT64_C(617)
#define N_MASK UINT64_C(65535)
#define N_VMAX (UINT64_MAX>>16)
typedef _Atomic uint64_t NAtomic;
typedef struct {unsigned roots,words;NAtomic *root,*node;unsigned spare[N_W];} NArena;
typedef struct {uint64_t w[6];} NKey;
typedef struct {NArena dir,hot;} NPool;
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
static inline bool n_init(NPool *p,unsigned shards){memset(p,0,sizeof *p);if(!shards||shards>16||!n_init_arena(&p->dir,shards,N_DWORDS))return false;if(!n_init_arena(&p->hot,shards*N_SLOTS,N_H)){n_end_arena(&p->dir);return false;}return true;}
static inline void n_end(NPool *p){n_end_arena(&p->dir);n_end_arena(&p->hot);}
static inline uint64_t n_mix(uint64_t x){x^=x>>30;x*=UINT64_C(0xbf58476d1ce4e5b9);x^=x>>27;x*=UINT64_C(0x94d049bb133111eb);return x^(x>>31);}
static inline uint64_t n_hash(NKey k,unsigned vec){uint64_t h=n_mix(vec+1);for(unsigned i=0;i<6;i++)h=n_mix(h^n_mix(k.w[i]+i));return h;}
static inline unsigned n_choices(NPool *p,NKey k,unsigned vec,unsigned b[N_CHOICES]){uint64_t h=n_hash(k,vec);for(unsigned i=0;i<N_CHOICES;i++)b[i]=(unsigned)(n_mix(h+UINT64_C(0x9e3779b97f4a7c15)*(i+1))%N_BUCKETS);return (unsigned)(h%p->dir.roots);}
static inline bool n_match(const uint64_t *d,NKey k,unsigned vec){return d[D_USED]==vec+1u&&!memcmp(d,k.w,sizeof k.w);}
/* Read only candidate entries, not the entire directory snapshot. */
static inline bool n_find(NPool *p,NKey k,unsigned vec,NToken *t){unsigned b[N_CHOICES],s=n_choices(p,k,vec,b);NArena *a=&p->dir;for(;;){uint64_t root=atomic_load(a->root+s);NAtomic *v=n_node(a,root);bool hit=false;NToken tmp={0};for(unsigned i=0;i<N_CHOICES&&!hit;i++)for(unsigned j=0;j<N_WAYS;j++){unsigned z=b[i]*N_WAYS+j;NAtomic *x=v+1+z*N_D;if(atomic_load(x+D_USED)!=vec+1u)continue;unsigned m=0;while(m<6&&atomic_load(x+m)==k.w[m])m++;if(m==6){tmp=(NToken){s*N_SLOTS+z,atomic_load(x+D_GEN),atomic_load(x+D_SEC)};hit=true;break;}}if(atomic_load(a->root+s)!=root)continue;if(hit)*t=tmp;return hit;}}
/* A stale directory token cannot mutate a closed or newer hot generation.
 * New generations lazily initialize only from zero or a closed predecessor. */
static inline NStatus n_hot(NPool *p,unsigned w,NToken t,uint64_t sec,bool qual,uint32_t units,uint32_t peer,bool ack,NRate *out){if(w>=N_W||t.slot>=p->hot.roots||!t.gen||sec>UINT32_MAX)return N_INVALID;if(sec<t.admitted)return N_LATE;for(;;){NRate r;uint64_t root=n_read(&p->hot,t.slot,r.v),*v=r.v;if(v[H_GEN]>t.gen||(v[H_GEN]==t.gen&&v[H_CLOSED]))return N_STALE;if(v[H_GEN]<t.gen){if(v[H_GEN]+1!=t.gen||(v[H_GEN]&&!v[H_CLOSED]))return N_STALE;memset(v,0,sizeof r.v);v[H_GEN]=t.gen;v[H_SEC]=t.admitted;}if(sec<v[H_SEC])return N_LATE;if(sec!=v[H_SEC]){v[H_SEC]=sec;for(unsigned i=H_ALL;i<N_H;i++)v[i]=0;}if(v[H_ALL]>=UINT32_MAX||v[H_RATE]>UINT32_MAX-(unsigned)qual||v[H_UNITS]>UINT32_MAX-units||v[H_ACK]>UINT32_MAX-(unsigned)ack||(root>>16)==N_VMAX)return N_EXHAUSTED;v[H_ALL]++;v[H_RATE]+=qual;v[H_UNITS]+=units;v[H_PEERS]|=peer;v[H_ACK]+=ack;if(n_publish(&p->hot,t.slot,w,root,v)){*out=r;return N_OK;}}}
/* A closed state is helpable: no worker owns retirement. A delayed closer
 * must compare the old generation, and replacement must honor close time. */
static inline NStatus n_close(NPool *p,unsigned w,NToken t,uint64_t sec){for(;;){uint64_t v[N_H],r=n_read(&p->hot,t.slot,v);if(v[H_GEN]>t.gen)return N_STALE;if(v[H_GEN]==t.gen&&v[H_CLOSED]){if(sec<v[H_CLOSED]-1)return N_LATE;return (r>>16)==N_VMAX?N_EXHAUSTED:N_OK;}if(v[H_GEN]<t.gen){if(v[H_GEN]+1!=t.gen||(v[H_GEN]&&!v[H_CLOSED]))return N_STALE;memset(v,0,sizeof v);v[H_GEN]=t.gen;v[H_SEC]=t.admitted;}if(sec<=v[H_SEC]||sec-v[H_SEC]<=N_TTL)return N_STALE;if((r>>16)==N_VMAX)return N_EXHAUSTED;v[H_CLOSED]=sec+1;if(n_publish(&p->hot,t.slot,w,r,v))return N_OK;}}
/* Structural snapshot only on miss or closed key. Placement chooses the least
 * occupied eligible bucket. An abandoned closed slot is available to helpers. */
static inline NStatus n_admit(NPool *p,unsigned w,NKey k,unsigned vec,uint64_t sec,NToken *out){unsigned b[N_CHOICES],s=n_choices(p,k,vec,b);for(;;){uint64_t v[N_DWORDS],root=n_read(&p->dir,s,v);unsigned hit=N_SLOTS,best=N_SLOTS,min=N_WAYS+1;for(unsigned i=0;i<N_CHOICES;i++)for(unsigned j=0;j<N_WAYS;j++){unsigned z=b[i]*N_WAYS+j;uint64_t *x=v+1+z*N_D;if(n_match(x,k,vec))hit=z;}if(hit!=N_SLOTS){uint64_t *x=v+1+hit*N_D;NToken t={s*N_SLOTS+hit,x[D_GEN],x[D_SEC]};uint64_t h[N_H];n_read(&p->hot,t.slot,h);if(h[H_GEN]<=t.gen&&!(h[H_GEN]==t.gen&&h[H_CLOSED])){*out=t;return N_OK;}if(h[H_GEN]>t.gen)continue;if(sec<h[H_CLOSED]-1)return N_LATE;best=hit;}if(sec<v[0])return N_LATE;if(best==N_SLOTS){for(unsigned i=0;i<N_CHOICES;i++){unsigned count=0,empty=N_SLOTS,expired=N_SLOTS;for(unsigned j=0;j<N_WAYS;j++){unsigned z=b[i]*N_WAYS+j;uint64_t *x=v+1+z*N_D;if(!x[D_USED]){if(empty==N_SLOTS)empty=z;continue;}count++;if(x[D_GEN]==UINT64_MAX)continue;uint64_t h[N_H];n_read(&p->hot,s*N_SLOTS+z,h);uint64_t last=h[H_GEN]==x[D_GEN]?h[H_SEC]:x[D_SEC];if(h[H_GEN]>x[D_GEN])continue;if((h[H_GEN]==x[D_GEN]&&h[H_CLOSED])?sec>=h[H_CLOSED]-1:(sec>last&&sec-last>N_TTL)){if(expired==N_SLOTS)expired=z;}}unsigned cand=empty!=N_SLOTS?empty:expired;if(cand!=N_SLOTS&&count<min){min=count;best=cand;}}}if(atomic_load(p->dir.root+s)!=root)continue;if(best==N_SLOTS)return N_FULL;uint64_t *x=v+1+best*N_D;if(x[D_GEN]==UINT64_MAX||(root>>16)==N_VMAX)return N_EXHAUSTED;if(x[D_USED]){NStatus close=n_close(p,w,(NToken){s*N_SLOTS+best,x[D_GEN],x[D_SEC]},sec);if(close==N_EXHAUSTED)return close;if(close!=N_OK)continue;}uint64_t gen=x[D_GEN]+1;memcpy(x,k.w,sizeof k.w);x[D_USED]=vec+1u;x[D_GEN]=gen;x[D_SEC]=sec;if(sec>v[0])v[0]=sec;if(n_publish(&p->dir,s,w,root,v)){*out=(NToken){s*N_SLOTS+best,gen,sec};return N_OK;}}}
static inline NStatus n_update(NPool *p,unsigned w,NKey k,unsigned vec,uint64_t sec,bool qual,uint32_t units,uint32_t peer,bool ack,NRate *out){if(!p||!p->dir.root||w>=N_W||vec>=3||!out||sec>UINT32_MAX)return N_INVALID;for(;;){NToken t;if(n_find(p,k,vec,&t)){NStatus rc=n_hot(p,w,t,sec,qual,units,peer,ack,out);if(rc!=N_STALE)return rc;}NStatus rc=n_admit(p,w,k,vec,sec,&t);if(rc!=N_OK)return rc;rc=n_hot(p,w,t,sec,qual,units,peer,ack,out);if(rc!=N_STALE)return rc;}}
#endif
