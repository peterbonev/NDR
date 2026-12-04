#ifndef NDR_SLOT_LEASE_H
#define NDR_SLOT_LEASE_H
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
/* All ownership changes use one atomic word. Tokens are local to one slot
 * and pool lifetime; callers must not copy/release a lease twice. */
typedef struct { _Atomic uint64_t word; } NdrSlotLease;
typedef struct { uint64_t generation; } NdrSlotToken;
typedef enum { NS_DENY, NS_OK, NS_FINALIZE, NS_EXHAUSTED } NdrSlotResult;
enum { NS_FREE=0, NS_WRITING=1, NS_LIVE=2, NS_RETIRING=3 };
#define NS_GEN_MAX (UINT64_MAX>>16)
#define NS_PIN_ONE UINT64_C(64)
#define NS_PIN_MASK UINT64_C(0xffc0)
#define NS_TRACK_MASK UINT64_C(60)
#define NS_BOTH_DONE UINT64_C(40)
static inline uint64_t ns_gen(uint64_t w){return w>>16;}
static inline unsigned ns_phase(uint64_t w){return (unsigned)(w&3);}
static inline unsigned ns_track(uint64_t w,unsigned t){return (unsigned)((w>>(2+2*t))&3);}
static inline bool ns_done(uint64_t w){return (w&NS_TRACK_MASK)==NS_BOTH_DONE;}
static inline bool ns_same(uint64_t w,NdrSlotToken t){return t.generation&&ns_gen(w)==t.generation;}
static inline bool ns_init(NdrSlotLease *s){atomic_init(&s->word,0);return atomic_is_lock_free(&s->word);}
static inline bool ns_cas(NdrSlotLease *s,uint64_t *old,uint64_t next){return atomic_compare_exchange_weak_explicit(&s->word,old,next,memory_order_acq_rel,memory_order_acquire);}
static inline NdrSlotResult ns_reserve(NdrSlotLease *s,NdrSlotToken *t){
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire);
    for(;;){if(ns_phase(w)!=NS_FREE)return NS_DENY;if(ns_gen(w)==NS_GEN_MAX)return NS_EXHAUSTED;
        uint64_t n=((ns_gen(w)+1)<<16)|NS_WRITING;
        if(ns_cas(s,&w,n)){t->generation=ns_gen(n);return NS_OK;}}
}
static inline NdrSlotResult ns_phase_change(NdrSlotLease *s,NdrSlotToken t,unsigned from,unsigned to){
    if(!t.generation||t.generation>NS_GEN_MAX)return NS_DENY;
    uint64_t w=(t.generation<<16)|from;
    return atomic_compare_exchange_strong_explicit(&s->word,&w,(t.generation<<16)|to,memory_order_acq_rel,memory_order_acquire)?NS_OK:NS_DENY;
}
static inline NdrSlotResult ns_publish(NdrSlotLease *s,NdrSlotToken t){return ns_phase_change(s,t,NS_WRITING,NS_LIVE);}
static inline NdrSlotResult ns_cancel(NdrSlotLease *s,NdrSlotToken t){return ns_phase_change(s,t,NS_WRITING,NS_FREE);}
/* Snapshot pin: acquire before touching any non-atomic record field. */
static inline NdrSlotResult ns_pin(NdrSlotLease *s,NdrSlotToken *t){
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire);
    for(;;){if(ns_phase(w)!=NS_LIVE||ns_done(w))return NS_DENY;if((w&NS_PIN_MASK)==NS_PIN_MASK)return NS_EXHAUSTED;
        if(ns_cas(s,&w,w+NS_PIN_ONE)){t->generation=ns_gen(w);return NS_OK;}}
}
/* Snapshot token can be retained as a value after unpin. Claim must match
 * that exact generation. A successful claim itself protects the record. */
static inline NdrSlotResult ns_claim(NdrSlotLease *s,NdrSlotToken t,unsigned track){
    if(track>=2)return NS_DENY;
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire),bit=UINT64_C(1)<<(2+2*track);
    for(;;){if(!ns_same(w,t)||ns_phase(w)!=NS_LIVE||ns_track(w,track)!=0)return NS_DENY;
        if(ns_cas(s,&w,w|bit))return NS_OK;}
}
static inline NdrSlotResult ns_unclaim(NdrSlotLease *s,NdrSlotToken t,unsigned track){
    if(track>=2)return NS_DENY;
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire),bit=UINT64_C(1)<<(2+2*track);
    for(;;){if(!ns_same(w,t)||ns_phase(w)!=NS_LIVE||ns_track(w,track)!=1)return NS_DENY;
        if(ns_cas(s,&w,w&~bit))return NS_OK;}
}
/* Exactly one last completion/unpin wins finalization. Strip ownership
 * bits when entering RETIRING. No new pins after both tracks complete. */
static inline uint64_t ns_maybe_retire(uint64_t w){return ns_done(w)&&!(w&NS_PIN_MASK)?(w&~UINT64_C(0xffff))|NS_RETIRING:w;}
static inline NdrSlotResult ns_complete(NdrSlotLease *s,NdrSlotToken t,unsigned track){
    if(track>=2)return NS_DENY;
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire),bit=UINT64_C(1)<<(2+2*track);
    for(;;){if(!ns_same(w,t)||ns_phase(w)!=NS_LIVE||ns_track(w,track)!=1)return NS_DENY;
        uint64_t n=ns_maybe_retire(w+bit);
        if(ns_cas(s,&w,n))return ns_phase(n)==NS_RETIRING?NS_FINALIZE:NS_OK;}
}
static inline NdrSlotResult ns_unpin(NdrSlotLease *s,NdrSlotToken t){
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire);
    for(;;){if(!ns_same(w,t)||ns_phase(w)!=NS_LIVE||!(w&NS_PIN_MASK))return NS_DENY;
        uint64_t n=ns_maybe_retire(w-NS_PIN_ONE);
        if(ns_cas(s,&w,n))return ns_phase(n)==NS_RETIRING?NS_FINALIZE:NS_OK;}
}
/* Only the NS_FINALIZE winner may remove directory membership, release
 * frame evidence and call recycle. No record access after recycle. */
static inline NdrSlotResult ns_recycle(NdrSlotLease *s,NdrSlotToken t){return ns_phase_change(s,t,NS_RETIRING,NS_FREE);}
#endif
