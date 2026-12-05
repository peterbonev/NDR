#ifndef NDR_5Y_ADMISSION_H
#define NDR_5Y_ADMISSION_H
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
/* Include after the pinned 5x ndr_strict.h. No frame access. */
enum { NY_EVIDENCE=1, NY_ENDPOINT=2, NY_FLOW=4, NY_L7_CANDIDATE=8,
       NY_FRAGMENT_HOLD=16, NY_PUBLISHED=128 };
static inline unsigned ny_policy(NxResult r, bool endpoint_valid){
    const bool partial=r.extent==NX_PREFIX||r.extent==NX_SNAPLEN;
    if(r.status==NX_FRAGMENT && r.route==NX_REASSEMBLY &&
       (r.extent==NX_OK||partial) && !endpoint_valid)
        return NY_EVIDENCE|NY_FRAGMENT_HOLD;
    if(r.status!=NX_OK||!endpoint_valid||r.l3>r.l4||r.l4>=r.end)
        return NY_EVIDENCE;
    if(r.route==NX_HEADERS&&partial)return NY_EVIDENCE|NY_ENDPOINT;
    if(r.route==NX_SESSION&&r.extent==NX_OK)
        return NY_EVIDENCE|NY_ENDPOINT|NY_FLOW|NY_L7_CANDIDATE;
    return NY_EVIDENCE;
}
/* Single-owner publication slot. Frame/record ownership and lifetime are
 * external requirements; this token is not a general-purpose reference pin.
 * Generation zero is reserved. Exhaustion denies further recycling. */
typedef struct { _Atomic uint64_t word; } NySlot;
#define NY_SHIFT 24u
#define NY_MAX_GEN (UINT64_MAX >> NY_SHIFT)
/* Invalid enumerators are represented by an explicit unknown code (15). */
static inline uint64_t ny_code(unsigned v,unsigned max){return v<=max?v:15u;}
static inline uint64_t ny_class(NxResult r){
    return (ny_code((unsigned)r.status,NX_INPUT)<<8)|
           (ny_code((unsigned)r.extent,NX_INPUT)<<12)|
           (ny_code((unsigned)r.route,NX_REASSEMBLY)<<16);
}
static inline bool ny_init(NySlot *s){
    atomic_init(&s->word,UINT64_C(1)<<NY_SHIFT);
    return atomic_is_lock_free(&s->word);
}
static inline bool ny_publish(NySlot *s,uint64_t g,NxResult r,bool ep){
    if(!g||g>NY_MAX_GEN)return false;
    uint64_t old=g<<NY_SHIFT;
    uint64_t next=old|NY_PUBLISHED|ny_class(r)|ny_policy(r,ep);
    return atomic_compare_exchange_strong_explicit(&s->word,&old,next,
        memory_order_release,memory_order_relaxed);
}
/* Permission for the generation observed at this instant. Not a lifetime pin. */
static inline uint64_t ny_snapshot(const NySlot *s,uint64_t g){
    uint64_t w=atomic_load_explicit(&s->word,memory_order_acquire);
    if(!g||(w>>NY_SHIFT)!=g||!(w&NY_PUBLISHED))return 0;
    return w;
}
static inline unsigned ny_read(const NySlot *s,uint64_t g){
    return (unsigned)(ny_snapshot(s,g)&127u);
}
/* Only the designated final consumer may recycle after all readers finish. */
static inline bool ny_recycle(NySlot *s,uint64_t g){
    if(!g||g>=NY_MAX_GEN)return false;
    uint64_t old=atomic_load_explicit(&s->word,memory_order_acquire);
    if((old>>NY_SHIFT)!=g||!(old&NY_PUBLISHED))return false;
    return atomic_compare_exchange_strong_explicit(&s->word,&old,(g+1)<<NY_SHIFT,
        memory_order_acq_rel,memory_order_relaxed);
}
#endif
