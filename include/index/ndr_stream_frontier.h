#ifndef NDR_STREAM_FRONTIER_H
#define NDR_STREAM_FRONTIER_H
/* Offline only: one publisher of the certified sorted prefix. A rank is
 * not evidence identity. Publish the slot and directory before advancing.
 * Consumers may drain a certified prefix on pressure or terminal shutdown.
 * Abort is never a successful EOF; staged results must be discarded. */
#include "ndr_index_scan.h"
typedef struct {
    uint64_t count,windows[2];
    _Atomic uint64_t rank,event;
    atomic_bool pressure;
    atomic_uint terminal; /* 0 running, 1 complete, 2 aborted */
} XiFrontier;
typedef struct {uint64_t rank,event,windows[2];bool pressure;unsigned terminal;} XiFrontView;
typedef enum { XI_WAIT, XI_WINDOW, XI_PRESSURE, XI_EOF, XI_ABORT } XiEligibility;
static inline bool xi_front_init(XiFrontier*f,uint64_t count,const uint64_t win[2]){
    if(!f||!win||win[0]>win[1])return false;
    f->count=count;f->windows[0]=win[0];f->windows[1]=win[1];
    atomic_init(&f->rank,0);atomic_init(&f->event,0);atomic_init(&f->pressure,false);atomic_init(&f->terminal,0);
    return atomic_is_lock_free(&f->rank)&&atomic_is_lock_free(&f->event)&&atomic_is_lock_free(&f->pressure)&&atomic_is_lock_free(&f->terminal);
}
static inline bool xi_front_publish(XiFrontier*f,uint64_t rank,uint64_t event){
    if(!f||atomic_load(&f->terminal)||!rank||rank>f->count||rank-1!=atomic_load(&f->rank)||event<atomic_load(&f->event))return false;
    atomic_store_explicit(&f->rank,rank,memory_order_release);
    atomic_store_explicit(&f->event,event,memory_order_release);
    atomic_store_explicit(&f->pressure,false,memory_order_release);return true;
}
static inline bool xi_front_pressure(XiFrontier*f){
    if(!f||atomic_load(&f->terminal))return false;
    atomic_store_explicit(&f->pressure,true,memory_order_release);return true;
}
static inline bool xi_front_stop(XiFrontier*f,bool success){
    if(!f||(success&&atomic_load(&f->rank)!=f->count))return false;
    unsigned expected=0;return atomic_compare_exchange_strong(&f->terminal,&expected,success?1u:2u);
}
/* Load event before rank: a newer rank paired with an older timestamp is
 * conservative; a newer timestamp cannot authorize an unpublished rank.
 * Terminal and pressure snapshots authorize only the already published prefix. */
static inline XiFrontView xi_front_view(const XiFrontier*f){
    XiFrontView v={.windows={f->windows[0],f->windows[1]}};
    v.terminal=atomic_load_explicit(&f->terminal,memory_order_acquire);
    v.pressure=atomic_load_explicit(&f->pressure,memory_order_acquire);
    v.event=atomic_load_explicit(&f->event,memory_order_acquire);
    v.rank=atomic_load_explicit(&f->rank,memory_order_acquire);return v;
}
static inline XiEligibility xi_front_eligible(XiFrontView v,unsigned track,uint64_t rank,uint64_t ns){
    if(track>1||!rank||rank>v.rank)return XI_WAIT;
    if(v.terminal)return v.terminal==1?XI_EOF:XI_ABORT;
    if(v.event>=v.windows[track]&&ns<=v.event-v.windows[track])return XI_WINDOW;
    return v.pressure?XI_PRESSURE:XI_WAIT;
}
/* Ordinary stat identity checks detect changes, not adversarial immutability.
 * Caller holds an immutable original FD and discards results on failure. */
static inline bool xi_checked_read(int fd,const XiScan*s,const XiEntry*e,void*buf,size_t cap){
    if(!s||!e||!buf||e->cap>cap||e->cap>e->wire||e->offset>UINT64_MAX-e->cap||s->identity.st_size<0||e->offset+e->cap>(uint64_t)s->identity.st_size)return false;
    return xi_source_same(fd,s)&&hfx_pf_read(fd,buf,e->cap,e->offset)&&xi_source_same(fd,s);
}
/* HOLD records remain separate from normal IOC and normal ordering ranks.
 * Caller must flush/rewind and validate the entire HOLD stream before replay. */
static inline bool xi_hold_valid(const XiHold*h,unsigned sources){
    return h&&h->e.source<sources&&h->e.ordinal&&h->e.wire&&h->e.cap<=h->e.wire&&h->e.offset<=UINT64_MAX-h->e.cap&&xi_dlt(h->e.dlt)&&(h->mask==1||h->mask==3);
}
#endif
