#ifndef NDR_RANK_ADMISSION_H
#define NDR_RANK_ADMISSION_H
/* Offline certified rank directory, not a payload queue. Caller owns cells
 * and the native leases. Each rank has one claimant; physical resources must
 * be released before retiring its rank. Provision at least window resources
 * for each required pool, or independently reserve capacity for the head.
 * Stop is cooperative: join publishers/consumers before cold abort cleanup.
 * A racing publication may finish after stop; never authorize aborted output. */
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef struct { _Atomic uint64_t claim,ready,retired; } XiRankCell;
typedef struct {
    XiRankCell *cells; uint64_t count; size_t window;
    _Atomic uint64_t published,reclaimed; atomic_bool aborted;
} XiRankGate;
typedef enum { XI_RANK_OK, XI_RANK_WAIT, XI_RANK_STOP, XI_RANK_INVALID } XiRankResult;
static inline bool xi_rank_init(XiRankGate*g,XiRankCell*c,size_t w,uint64_t n){
    if(!g||!c||!w||(w&(w-1))||n==UINT64_MAX)return false;
    g->cells=c;g->count=n;g->window=w;
    atomic_init(&g->published,0);atomic_init(&g->reclaimed,0);atomic_init(&g->aborted,false);
    for(size_t i=0;i<w;i++){atomic_init(&c[i].claim,0);atomic_init(&c[i].ready,0);atomic_init(&c[i].retired,0);}
    return atomic_is_lock_free(&g->published)&&atomic_is_lock_free(&g->reclaimed)&&atomic_is_lock_free(&g->aborted)&&atomic_is_lock_free(&c[0].claim)&&atomic_is_lock_free(&c[0].ready)&&atomic_is_lock_free(&c[0].retired);
}
static inline XiRankCell*xi_rank_cell(const XiRankGate*g,uint64_t r){return &g->cells[(r-1)&(g->window-1)];}
static inline uint64_t xi_rank_previous(const XiRankGate*g,uint64_t r){return r>g->window?r-g->window:0;}
static inline XiRankResult xi_rank_claim(XiRankGate*g,uint64_t r){
    if(!g||!r||r>g->count)return XI_RANK_INVALID;
    if(atomic_load(&g->aborted))return XI_RANK_STOP;
    uint64_t low=atomic_load(&g->reclaimed);
    if(r<=low)return XI_RANK_INVALID;
    if(r-low>g->window)return XI_RANK_WAIT;
    uint64_t previous=xi_rank_previous(g,r);
    return atomic_compare_exchange_strong(&xi_rank_cell(g,r)->claim,&previous,r)?XI_RANK_OK:XI_RANK_INVALID;
}
/* Helping is bounded by the current window per call. Any producer or
 * consumer can advance; no owner waits for a missing rank while holding a lock. */
static inline uint64_t xi_rank_advance(XiRankGate*g,bool reclaim){
    _Atomic uint64_t *front=reclaim?&g->reclaimed:&g->published;
    for(size_t i=0;i<g->window;i++){
        uint64_t p=atomic_load(front);if(p==g->count)break;
        XiRankCell*c=xi_rank_cell(g,p+1);
        if(atomic_load(reclaim?&c->retired:&c->ready)!=p+1)break;
        (void)atomic_compare_exchange_strong(front,&p,p+1);
    }
    return atomic_load(front);
}
/* Caller has fully published immutable record and native lease before call.
 * The owning producer may finish a publication that races with abort. */
static inline bool xi_rank_publish(XiRankGate*g,uint64_t r){
    if(!g||!r||r>g->count)return false;
    XiRankCell*c=xi_rank_cell(g,r);uint64_t prev=xi_rank_previous(g,r);
    if(atomic_load(&c->claim)!=r||!atomic_compare_exchange_strong(&c->ready,&prev,r))return false;
    (void)xi_rank_advance(g,false);return true;
}
/* Only the native finalization winner can retire. All record accesses and
 * physical resource release must precede this call. No late duplicate owner. */
static inline bool xi_rank_retire(XiRankGate*g,uint64_t r){
    if(!g||!r||r>atomic_load(&g->published))return false;
    XiRankCell*c=xi_rank_cell(g,r);uint64_t prev=xi_rank_previous(g,r);
    if(atomic_load(&c->ready)!=r||!atomic_compare_exchange_strong(&c->retired,&prev,r))return false;
    (void)xi_rank_advance(g,true);return true;
}
static inline void xi_rank_abort(XiRankGate*g){atomic_store(&g->aborted,true);}
static inline bool xi_rank_complete(const XiRankGate*g){return !atomic_load(&g->aborted)&&atomic_load(&g->published)==g->count&&atomic_load(&g->reclaimed)==g->count;}
#endif
