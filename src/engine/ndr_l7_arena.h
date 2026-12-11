#ifndef HFX_NDR_L7_ARENA_H
#define HFX_NDR_L7_ARENA_H
/* Included after the L7 record declarations in ndr_tcp_http.h. All regions
 * are fixed at initialization. One writer owns a shard; relocate/destroy only
 * when quiescent and no borrowed views survive. IDs are local to the directory,
 * not persistent slab identities. Frame references are owned separately. */
#include "ndr_arena_ref.h"
#include <string.h>

typedef struct {
    size_t sessions,flows,handshakes,events,fragments,dns,bytes;
} HfxL7Layout;
typedef struct {
    HfxArena arena;
    HfxL7Layout layout;
    uint32_t event_used;
    uint64_t next_flow_id,next_session_id;
    HfxL7Stats stats;
    HfxIocSpanObserver ioc_span;
} HfxL7Engine;
static inline bool hfx_l7_layout(HfxL7Layout *l){
    if(!l)return false;
    HfxL7Layout x={0};size_t end=_Alignof(max_align_t);
#define HFX_L7_PLACE(F,N,T) hfx_arena_place(&end,(N),sizeof(T),_Alignof(T),&x.F)
    if(!HFX_L7_PLACE(sessions,HFX_L7_SESSIONS,HfxTcpSession)||
       !HFX_L7_PLACE(flows,HFX_L7_FLOWS,HfxFlow)||
       !HFX_L7_PLACE(handshakes,HFX_L7_HANDSHAKES,HfxHandshake)||
       !HFX_L7_PLACE(events,HFX_L7_EVENTS,HfxHttpEvent)||
       !HFX_L7_PLACE(fragments,HFX_IP_FRAG_ASMS,HfxIpFragAsm)||
       !HFX_L7_PLACE(dns,HFX_DNS_SLOTS,HfxDnsTxn))return false;
#undef HFX_L7_PLACE
    x.bytes=end;*l=x;return true;
}
static inline bool hfx_l7_layout_valid(const HfxL7Engine *e){
    HfxL7Layout x;
    return e&&hfx_l7_layout(&x)&&e->arena.base&&e->arena.slab_id!=0&&
        e->arena.bytes==x.bytes&&e->layout.bytes==x.bytes&&
        e->layout.sessions==x.sessions&&e->layout.flows==x.flows&&
        e->layout.handshakes==x.handshakes&&e->layout.events==x.events&&
        e->layout.fragments==x.fragments&&e->layout.dns==x.dns&&
        e->event_used<=HFX_L7_EVENTS&&
        hfx_arena_range(&e->arena,x.sessions,HFX_L7_SESSIONS*sizeof(HfxTcpSession),_Alignof(HfxTcpSession));
}
/* Fast views: caller owns the shard or has joined all its workers. The layout
 * is immutable and checked once at init; never retain these pointers. */
#define HFX_L7_VIEW(F,T) \
static inline T *hfx_l7_##F(const HfxL7Engine *e){ \
    return e->arena.base?(T *)(e->arena.base+e->layout.F):NULL; \
}
HFX_L7_VIEW(sessions,HfxTcpSession)
HFX_L7_VIEW(flows,HfxFlow)
HFX_L7_VIEW(handshakes,HfxHandshake)
HFX_L7_VIEW(events,HfxHttpEvent)
HFX_L7_VIEW(fragments,HfxIpFragAsm)
HFX_L7_VIEW(dns,HfxDnsTxn)
#undef HFX_L7_VIEW
/* Requires zero-initialized engine or one previously released by storage_end. */
static inline bool hfx_l7_storage_init(HfxL7Engine *e){
    if(!e||e->arena.base)return false;
    HfxL7Layout l;
    if(!hfx_l7_layout(&l))return false;
    HfxL7Engine next={0};next.layout=l;
    if(!hfx_arena_init(&next.arena,1,l.bytes))return false;
    if(!hfx_l7_layout_valid(&next)){hfx_arena_end(&next.arena);return false;}
    *e=next;return true;
}
/* Caller has released all TCP and fragment frame references first. */
static inline void hfx_l7_storage_end(HfxL7Engine *e){
    if(e){hfx_arena_end(&e->arena);e->layout=(HfxL7Layout){0};e->event_used=0;}
}
/* Event IDs are append-only indices for the shard lifetime, never recycled.
 * Allocation returns a borrowed view; parser state stores only the index. */
static inline HfxHttpEvent *hfx_l7_event_reserve(HfxL7Engine *e,uint32_t *index){
    if(!e||!index||!e->arena.base||e->event_used>=HFX_L7_EVENTS)return NULL;
    *index=e->event_used++;return &hfx_l7_events(e)[*index];
}
static inline bool hfx_l7_event_body(HfxL7Engine *e,uint32_t index,uint64_t session_id,unsigned dir,size_t bytes){
    if(!e||!e->arena.base||index>=HFX_L7_EVENTS||index>=e->event_used||dir>1)return false;
    HfxHttpEvent *v=&hfx_l7_events(e)[index];
    if(v->session_id!=session_id||v->direction!=dir||UINT64_MAX-v->body_bytes<bytes)return false;
    v->body_bytes+=(uint64_t)bytes;return true;
}
#endif
