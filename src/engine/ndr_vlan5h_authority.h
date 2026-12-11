/* VLAN.5h bounded append-only in-memory closed episode journal; no disk durability. */
#ifndef NDR_VLAN5H_AUTHORITY_H
#define NDR_VLAN5H_AUTHORITY_H
#include "ndr_vlan5_packet.h"
enum { H_LAST,H_EPOCH,H_ACTIVE,H_COUNT,H_BYTES,H_GEN,H_OPENED,H_CLOSED,
       H_PROVEN,H_HEADERS,H_FETCHED,H_SKIPPED,H_JOURNAL,H_PERMIT0,H_PERMIT1,H_PERMIT2,H_PERMIT3,H_REVOKED,H_WORDS };
enum { H_RESERVED, H_ABANDONED, H_COMMITTED };
#define H_JWORDS (ndr5_KW+2u+H_WORDS)
typedef struct { atomic_uint status; ndr5_A64 words[H_JWORDS]; } HJournal;
typedef struct { const void *owner; unsigned worker; uint64_t serial; bool pending,bound,observed; uint64_t absent_root; ndr5_Key key,source; ndr5_Ref ref; unsigned vec; uint64_t epoch; } HTicket;
typedef struct { uint64_t finished,normal,accounted,stale,failed,cancelled,journal_full,headers,wire,captured,fetched,skipped; } HStats;
typedef struct { ndr5_Pair p; HfxArena journal_arena; size_t journal_off; unsigned capacity; atomic_uint cursor; HTicket ticket[ndr5_W]; HStats stats[ndr5_W]; } Ndr5h;
typedef enum { H_OPEN,H_ACCOUNT,H_RECOVER,H_PROVE,H_REVOKE,H_OPEN_ACCOUNT } HOp;
typedef struct { uint64_t v[H_WORDS]; } HState;
static inline HJournal *h_journal(const Ndr5h*g){return (HJournal *)(g->journal_arena.base+g->journal_off);}
static inline bool h_journal_layout(unsigned cap,size_t *off,size_t *end){
    *end=_Alignof(max_align_t);
    return cap&&cap<=65536&&hfx_arena_place(end,cap,sizeof(HJournal),_Alignof(HJournal),off);
}
static inline bool h_journal_valid(const Ndr5h*g){
    size_t off,end;
    return g&&h_journal_layout(g->capacity,&off,&end)&&g->journal_off==off&&g->journal_arena.bytes==end&&
        hfx_arena_range(&g->journal_arena,off,(size_t)g->capacity*sizeof(HJournal),_Alignof(HJournal));
}
static inline ndr5_Status h_init(Ndr5h *g,unsigned buckets,unsigned capacity){
    if(!g||!capacity||capacity>65536)return ndr5_INVALID;
    memset(g,0,sizeof *g);
    ndr5_Status s=ndr5_pair_init(&g->p,buckets);if(s!=ndr5_OK)return s;
    ndr5_Arena *a=&g->p.target.hot;unsigned roots=a->roots;
    ndr5_destroy(a);memset(a,0,sizeof *a);s=ndr5_arena_init(a,roots,H_WORDS);
    if(s!=ndr5_OK){ndr5_pair_end(&g->p);return s;}
    size_t off,end;
    if(!h_journal_layout(capacity,&off,&end)||!hfx_arena_init(&g->journal_arena,1,end)){ndr5_pair_end(&g->p);return ndr5_NOMEM;}
    g->journal_off=off;
    g->capacity=capacity;atomic_init(&g->cursor,0);
    for(unsigned i=0;i<capacity;i++){atomic_init(&h_journal(g)[i].status,H_RESERVED);for(unsigned j=0;j<H_JWORDS;j++)atomic_init(&h_journal(g)[i].words[j],0);}
    if(!atomic_is_lock_free(&g->cursor)||!atomic_is_lock_free(&h_journal(g)[0].status)||!atomic_is_lock_free(&h_journal(g)[0].words[0])){hfx_arena_end(&g->journal_arena);ndr5_pair_end(&g->p);return ndr5_UNSUPPORTED;}
    return ndr5_OK;
}
static inline ndr5_Status h_end(Ndr5h *g){if(!g)return ndr5_INVALID;ndr5_Status s=ndr5_pair_end(&g->p);if(s==ndr5_OK){hfx_arena_end(&g->journal_arena);g->journal_off=0;g->capacity=0;}return s;}
static inline bool h_register(Ndr5h *g,unsigned w){return g&&ndr5_register_worker(&g->p,w);}
static inline ndr5_Status h_unregister(Ndr5h *g,unsigned w){if(!g||w>=ndr5_W)return ndr5_INVALID;if(g->ticket[w].pending)return ndr5_STALE;return ndr5_unregister_worker(&g->p,w);}
/* The reserved ID belongs to exactly one successful OPEN. Helpers copy
 * identical closed snapshots using atomic words; no exclusive writer to stall. */
static inline unsigned h_reserve(Ndr5h *g){unsigned n=atomic_load(&g->cursor);while(n<g->capacity){if(atomic_compare_exchange_weak(&g->cursor,&n,n+1))return n+1;}return 0;}
static inline bool h_archive(Ndr5h *g,const uint64_t *key,unsigned slot,unsigned vec,const HState *s){
    uint64_t id=s->v[H_JOURNAL];if(!id||id>g->capacity||s->v[H_ACTIVE])return false;
    HJournal *j=&h_journal(g)[id-1];unsigned state=atomic_load(&j->status);
    if(state==H_COMMITTED)return true;
    if(state!=H_RESERVED)return false;
    for(unsigned i=0;i<ndr5_KW;i++)atomic_store(&j->words[i],key[i]);
    atomic_store(&j->words[ndr5_KW],slot);atomic_store(&j->words[ndr5_KW+1],vec);
    for(unsigned i=0;i<H_WORDS;i++)atomic_store(&j->words[ndr5_KW+2+i],s->v[i]);
    atomic_store(&j->status,H_COMMITTED);return true;
}
/* Snapshot readers see only committed records. Same-value helper writes do
 * not change the immutable logical record, even if a helper was delayed. */
static inline ndr5_Status h_record(Ndr5h *g,unsigned id,uint64_t out[H_JWORDS]){
    if(!g||!out||!id||id>g->capacity)return ndr5_INVALID;
    if(id>atomic_load(&g->cursor)||atomic_load(&h_journal(g)[id-1].status)!=H_COMMITTED)return ndr5_MISSING;
    for(unsigned i=0;i<H_JWORDS;i++)out[i]=atomic_load(&h_journal(g)[id-1].words[i]);
    return ndr5_OK;
}
static inline bool h_recyclable(Ndr5h *g,ndr5_Pool *p,unsigned slot,const uint64_t *way,uint64_t ns){
    if(!way[ndr5_SG]||way[ndr5_SP]||way[ndr5_SG]==UINT64_MAX)return false;
    uint64_t latest=way[ndr5_SL];HState s;
    for(unsigned j=0;j<3;j++){
        ndr5_read_state(&p->hot,slot*3+j,s.v);
        if(s.v[H_GEN]!=way[ndr5_SG])continue;
        if(s.v[H_ACTIVE])return false;
        if(s.v[H_EPOCH]&&!h_archive(g,way,slot,j,&s))return false;
        if(s.v[H_LAST]>latest)latest=s.v[H_LAST];
    }
    return ns>latest&&ns-latest>p->ttl;
}
/* The target uses wider hot records than 5f. Never call ndr5_acquire or
 * ndr5_operate on this target: those routines assume six hot words. */
static inline ndr5_Status h_pin_checked(Ndr5h *g,unsigned w,ndr5_Key k,uint64_t ns,bool create,ndr5_Token *out,const uint64_t *expected_root,uint64_t *missing_root){
    if(!g||!out||!ndr5_registered(&g->p,w))return ndr5_STALE;
    ndr5_Pool *p=&g->p.target;ndr5_Held *h=&p->held[w];
    if(h->held)return ndr5_STALE;
    if(h->serial==UINT64_MAX)return ndr5_EXHAUSTED;
    ndr5_Arena *a=&p->structural;unsigned b=ndr5_bucket(a,k);uint64_t v[ndr5_WAYS*ndr5_SW];
    for(;;){uint64_t root=ndr5_read_state(a,b,v);unsigned hit=ndr5_WAYS,freeway=ndr5_WAYS,old=ndr5_WAYS;
        if(expected_root&&root!=*expected_root)return ndr5_STALE;
        for(unsigned j=0;j<ndr5_WAYS;j++){uint64_t *x=v+j*ndr5_SW;
            if(x[ndr5_SG]&&!memcmp(x,k.w,sizeof k.w)){hit=j;break;}
            if(!x[ndr5_SG]&&freeway==ndr5_WAYS)freeway=j;}
        if(hit==ndr5_WAYS&&!create){if(missing_root)*missing_root=root;return ndr5_MISSING;}
        if(hit==ndr5_WAYS&&freeway==ndr5_WAYS)for(unsigned j=0;j<ndr5_WAYS;j++)if(h_recyclable(g,p,b*ndr5_WAYS+j,v+j*ndr5_SW,ns)){old=j;break;}
        unsigned way=hit!=ndr5_WAYS?hit:freeway!=ndr5_WAYS?freeway:old;
        if(way==ndr5_WAYS){if(atomic_load(&ndr5_roots(a)[b])!=root)continue;return ndr5_FULL;}
        uint64_t pins=0;for(unsigned j=0;j<ndr5_WAYS;j++)pins+=(unsigned)__builtin_popcountll(v[j*ndr5_SW+ndr5_SP]);
        if(ndr5_VMAX-(root>>16)<pins+2)return ndr5_EXHAUSTED;
        uint64_t *x=v+way*ndr5_SW,bit=UINT64_C(1)<<w;
        if(hit==ndr5_WAYS){uint64_t gen=x[ndr5_SG]+1;memset(x,0,ndr5_SW*sizeof *x);memcpy(x,k.w,sizeof k.w);x[ndr5_SG]=gen;}
        if(x[ndr5_SP]&bit)return ndr5_STALE;
        x[ndr5_SP]|=bit;if(create&&ns>x[ndr5_SL])x[ndr5_SL]=ns;
        if(ndr5_publish(a,b,w,root,v)){h->r=(ndr5_Ref){b*ndr5_WAYS+way,x[ndr5_SG]};h->held=true;h->serial++;*out=(ndr5_Token){p,h->r,w,h->serial};return ndr5_OK;}
    }
}
static inline ndr5_Status h_pin(Ndr5h *g,unsigned w,ndr5_Key k,uint64_t ns,bool create,ndr5_Token *out){return h_pin_checked(g,w,k,ns,create,out,NULL,NULL);}
static inline ndr5_Status h_unpin(Ndr5h *g,unsigned w,ndr5_Token t){return g?ndr5_target_release(&g->p,w,t):ndr5_INVALID;}
static inline bool h_valid(Ndr5h *g,unsigned w,ndr5_Token t,unsigned vec){return g&&vec<3&&ndr5_registered(&g->p,w)&&ndr5_valid(&g->p.target,w,t);}
static inline ndr5_Status h_read(Ndr5h *g,unsigned w,ndr5_Token t,unsigned vec,HState *s){
    if(!s||!h_valid(g,w,t,vec))return ndr5_STALE;
    ndr5_read_state(&g->p.target.hot,t.r.slot*3+vec,s->v);
    if(s->v[H_GEN]!=t.r.generation){memset(s,0,sizeof *s);s->v[H_GEN]=t.r.generation;}return ndr5_OK;
}
/* Account only against the exact observed generation/epoch. Recovery and
 * accounting race through one CAS; stale packets cannot reopen or alter an
 * episode. OPEN resets episode counters; durable history/export is separate. */
static inline ndr5_Status h_apply(Ndr5h *g,unsigned w,ndr5_Token t,unsigned vec,HOp op,uint64_t epoch,uint64_t ns,uint64_t gap,bool header,uint64_t wire,uint64_t captured,uint64_t fetched,const uint64_t permit[4],HState *result){
    if(!h_valid(g,w,t,vec))return ndr5_STALE;
    if((op==H_ACCOUNT||op==H_OPEN_ACCOUNT)&&fetched>captured)return ndr5_INVALID;
    ndr5_Arena *a=&g->p.target.hot;unsigned i=t.r.slot*3+vec;HState s;
    for(;;){uint64_t root=ndr5_read_state(a,i,s.v),*v=s.v;unsigned reservation=0;
        if(v[H_GEN]>t.r.generation)return ndr5_STALE;
        if(v[H_GEN]<t.r.generation){memset(v,0,sizeof s.v);v[H_GEN]=t.r.generation;}
        if(v[H_EPOCH]!=epoch)return ndr5_STALE;
        if((root>>16)==ndr5_VMAX)return ndr5_EXHAUSTED;
        if(op==H_OPEN||op==H_OPEN_ACCOUNT){if(v[H_ACTIVE]||ns<v[H_LAST])return ndr5_STALE;
            if(epoch==UINT64_MAX)return ndr5_EXHAUSTED;
            if(epoch){uint64_t b[ndr5_WAYS*ndr5_SW];ndr5_read_state(&g->p.target.structural,t.r.slot/ndr5_WAYS,b);if(!h_archive(g,b+(t.r.slot%ndr5_WAYS)*ndr5_SW,t.r.slot,vec,&s))return ndr5_STALE;}
            reservation=h_reserve(g);if(!reservation){if(g->stats[w].journal_full==UINT64_MAX)return ndr5_EXHAUSTED;g->stats[w].journal_full++;return ndr5_FULL;}
            memset(v,0,sizeof s.v);v[H_GEN]=t.r.generation;v[H_EPOCH]=epoch+1;v[H_ACTIVE]=1;v[H_LAST]=v[H_OPENED]=ns;v[H_JOURNAL]=reservation;
            if(op==H_OPEN_ACCOUNT){v[H_COUNT]=1;v[H_BYTES]=wire;v[H_HEADERS]=header?1u:0u;v[H_FETCHED]=fetched;v[H_SKIPPED]=captured-fetched;}
        }else if(op==H_ACCOUNT){if(!v[H_ACTIVE])return ndr5_STALE;
            if(v[H_COUNT]==UINT64_MAX||UINT64_MAX-v[H_BYTES]<wire||UINT64_MAX-v[H_FETCHED]<fetched||UINT64_MAX-v[H_SKIPPED]<captured-fetched||(header&&v[H_HEADERS]==UINT64_MAX))return ndr5_EXHAUSTED;
            v[H_COUNT]++;v[H_BYTES]+=wire;v[H_FETCHED]+=fetched;v[H_SKIPPED]+=captured-fetched;if(header)v[H_HEADERS]++;if(ns>v[H_LAST])v[H_LAST]=ns;
        }else if(op==H_RECOVER){if(!v[H_ACTIVE])return ndr5_STALE;
            if(ns<=v[H_LAST]||ns-v[H_LAST]<=gap)return ndr5_UNCHANGED;
            v[H_ACTIVE]=0;v[H_CLOSED]=v[H_LAST];v[H_PROVEN]=0;
        }else if(op==H_PROVE){/* Call only after external permit verification. */
            if(!permit||!(permit[0]|permit[1]|permit[2]|permit[3]))return ndr5_INVALID;
            if(!v[H_ACTIVE]||!epoch||v[H_REVOKED])return ndr5_STALE;
            if(v[H_PROVEN]==epoch)return memcmp(v+H_PERMIT0,permit,4*sizeof *permit)?ndr5_STALE:ndr5_UNCHANGED;
            memcpy(v+H_PERMIT0,permit,4*sizeof *permit);v[H_PROVEN]=epoch;
        }else if(op==H_REVOKE){if(!permit||!v[H_ACTIVE]||!epoch||v[H_PROVEN]!=epoch||memcmp(v+H_PERMIT0,permit,4*sizeof *permit))return ndr5_STALE;
            v[H_PROVEN]=0;v[H_REVOKED]=1;
        }else return ndr5_INVALID;
        if(ndr5_publish(a,i,w,root,v)){
            if(op==H_RECOVER){uint64_t b[ndr5_WAYS*ndr5_SW];ndr5_read_state(&g->p.target.structural,t.r.slot/ndr5_WAYS,b);if(!h_archive(g,b+(t.r.slot%ndr5_WAYS)*ndr5_SW,t.r.slot,vec,&s))return ndr5_STALE;}
            if(result)*result=s;
            return ndr5_OK;
        }
        if(reservation)atomic_store(&h_journal(g)[reservation-1].status,H_ABANDONED);
    }
}
/* One outstanding ticket per exclusive worker. No pin survives the prefix read.
 * A stale generation/epoch is an explicit accounting loss, not a new episode. */
static inline ndr5_Status h_begin(Ndr5h *g,unsigned w,const PacketRecord *p,uint64_t ns,uint64_t gap,HTicket *out){
    if(!g||!out||!ndr5_registered(&g->p,w)||g->ticket[w].pending)return ndr5_STALE;
    HTicket t={0};if(g->ticket[w].serial==UINT64_MAX)return ndr5_EXHAUSTED;
    if(!ndr5_packet_key(p,&t.key,&t.vec)||!ndr5_source_key(&t.source,(ndr5_Ref){0,1},p->src,p->ip_version,p->protocol,p->have_ports?p->sport:0))return ndr5_INVALID;
    t.owner=g;t.worker=w;
    ndr5_Token pin;HState s;ndr5_Status rc=h_pin_checked(g,w,t.key,0,false,&pin,NULL,&t.absent_root);
    if(rc==ndr5_OK){for(;;){rc=h_read(g,w,pin,t.vec,&s);if(rc!=ndr5_OK)break;
        t.observed=true;t.ref=pin.r;t.epoch=s.v[H_EPOCH];
        if(!s.v[H_ACTIVE])break;
        if(ns<=s.v[H_LAST]||ns-s.v[H_LAST]<=gap){t.bound=true;break;}
        rc=h_apply(g,w,pin,t.vec,H_RECOVER,s.v[H_EPOCH],ns,gap,false,0,0,0,NULL,NULL);
        if(rc==ndr5_STALE||rc==ndr5_UNCHANGED)continue;
        break;}
        ndr5_Status end=h_unpin(g,w,pin);if(end!=ndr5_OK)return end;
    }else if(rc==ndr5_MISSING)rc=ndr5_OK;
    if(rc!=ndr5_OK)return rc;
    t.pending=true;t.serial=g->ticket[w].serial+1;g->ticket[w]=t;*out=t;return ndr5_OK;
}
static inline bool h_ticket_valid(Ndr5h *g,unsigned w,HTicket t){return g&&ndr5_registered(&g->p,w)&&g->ticket[w].pending&&t.owner==g&&t.worker==w&&t.serial==g->ticket[w].serial;}
static inline ndr5_Status h_cancel(Ndr5h *g,unsigned w,HTicket t){if(!h_ticket_valid(g,w,t))return ndr5_STALE;if(g->stats[w].cancelled==UINT64_MAX)return ndr5_EXHAUSTED;g->stats[w].cancelled++;g->ticket[w].pending=false;return ndr5_OK;}
/* Totals are exclusive-worker counters, readable after join. Invalid inputs
 * do not consume a ticket. Every consumed finish falls in one category. */
static inline ndr5_Status h_finish(Ndr5h *g,unsigned w,HTicket t,const PacketRecord *p,uint64_t ns,bool header,uint64_t wire,uint64_t cap,uint64_t fetched){
    if(!h_ticket_valid(g,w,t))return ndr5_STALE;
    t=g->ticket[w];ndr5_Key key,source;unsigned vec;if(!ndr5_packet_key(p,&key,&vec)||!ndr5_source_key(&source,(ndr5_Ref){0,1},p->src,p->ip_version,p->protocol,p->have_ports?p->sport:0)||vec!=t.vec||memcmp(&key,&t.key,sizeof key)||memcmp(&source,&t.source,sizeof source)||(header&&!t.bound)||fetched>cap)return ndr5_INVALID;
    HStats *z=&g->stats[w];if(z->finished==UINT64_MAX||UINT64_MAX-z->wire<wire||UINT64_MAX-z->captured<cap||UINT64_MAX-z->fetched<fetched||UINT64_MAX-z->skipped<cap-fetched)return ndr5_EXHAUSTED;
    ndr5_Status rc=ndr5_OK;
    if(t.bound){ndr5_Token pin;rc=h_pin(g,w,t.key,0,false,&pin);
        if(rc==ndr5_OK){if(pin.r.slot!=t.ref.slot||pin.r.generation!=t.ref.generation)rc=ndr5_STALE;
            else rc=h_apply(g,w,pin,t.vec,H_ACCOUNT,t.epoch,ns,0,header,wire,cap,fetched,NULL,NULL);
            ndr5_Status end=h_unpin(g,w,pin);if(end!=ndr5_OK)rc=end;
        }
        if(rc==ndr5_MISSING)rc=ndr5_STALE;
    }
    z->finished++;z->headers+=header;z->wire+=wire;z->captured+=cap;z->fetched+=fetched;z->skipped+=cap-fetched;
    if(!t.bound)z->normal++;else if(rc==ndr5_OK)z->accounted++;else if(rc==ndr5_STALE)z->stale++;else z->failed++;
    g->ticket[w].pending=false;return rc;
}
#endif
