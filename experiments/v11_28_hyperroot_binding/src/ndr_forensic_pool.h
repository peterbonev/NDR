/* V11.30B: independent bounded raw-frame pool. C11, no packet-path I/O.
 * Original bytes are copied once, then exposed only through const leases.
 * One owner per claimed role; do not retain pointers after finishing.
 * Completion means a trusted sink acknowledged durability, not that this
 * component itself persisted or sealed anything. Destroy only at quiescence.
 */
#ifndef NDR_FORENSIC_POOL_H
#define NDR_FORENSIC_POOL_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#define HFX_F_GEN_MAX (UINT64_MAX >> 5)
#define HFX_F_WRITING UINT64_C(16)
#define HFX_F_MASK UINT64_C(31)
enum { HFX_F_NDR=0, HFX_F_EVIDENCE=1 };
enum { HFX_F_PENDING=1, HFX_F_HELD=2, HFX_F_FINISHING=3 };
enum { HFX_F_TRUNCATED=1u, HFX_F_PARTIAL=2u, HFX_F_CLOCK=4u,
       HFX_F_BAD_INPUT=8u, HFX_F_FULL=16u, HFX_F_STORAGE=32u,
       HFX_F_CAPTURE_LOSS=64u };
typedef struct {
    uint64_t sequence,mode_epoch,original_ns,receive_utc_ns,receive_mono_ns;
    uint32_t source,interface_id,section,dlt,captured_len,wire_len,available_len;
    bool original_present,original_required;
} HfxForensicMeta;
typedef struct { uint32_t slot; uint64_t generation; } HfxForensicRef;
typedef struct {
    atomic_uint_fast64_t control;
    HfxForensicMeta meta;
    unsigned flags;
} HfxForensicSlot;
typedef struct {
    HfxForensicSlot *slots;
    uint8_t *bytes;
    uint32_t capacity,frame_bytes,probe_limit;
    atomic_uint_fast64_t cursor,stored,ndr_done,durable,failed,rejected;
    atomic_uint_fast64_t lost_bytes;
    atomic_uint integrity;
} HfxForensicPool;
typedef struct {
    HfxForensicRef ref;
    unsigned role,flags;
    HfxForensicMeta meta;
    const uint8_t *bytes;
} HfxForensicLease;

static inline bool hfx_f_init(HfxForensicPool *p,uint32_t capacity,uint32_t frame_bytes,uint32_t probe_limit){
    if(!p||!capacity||!frame_bytes||!probe_limit||probe_limit>capacity||
       capacity>65536u||frame_bytes>65536u||(size_t)capacity>SIZE_MAX/frame_bytes)return false;
    memset(p,0,sizeof *p);
    p->slots=calloc(capacity,sizeof *p->slots);p->bytes=malloc((size_t)capacity*frame_bytes);
    if(!p->slots||!p->bytes){free(p->slots);free(p->bytes);p->slots=NULL;p->bytes=NULL;return false;}
    p->capacity=capacity;p->frame_bytes=frame_bytes;p->probe_limit=probe_limit;
    for(uint32_t i=0;i<capacity;i++)atomic_init(&p->slots[i].control,0);
    atomic_init(&p->cursor,0);atomic_init(&p->stored,0);atomic_init(&p->ndr_done,0);
    atomic_init(&p->durable,0);atomic_init(&p->failed,0);atomic_init(&p->rejected,0);
    atomic_init(&p->lost_bytes,0);atomic_init(&p->integrity,0);
    if(!atomic_is_lock_free(&p->slots[0].control)||!atomic_is_lock_free(&p->cursor)||
       !atomic_is_lock_free(&p->integrity)){
        free(p->slots);free(p->bytes);p->slots=NULL;p->bytes=NULL;return false;
    }
    return true;
}
static inline void hfx_f_destroy(HfxForensicPool *p){
    if(p){free(p->slots);free(p->bytes);p->slots=NULL;p->bytes=NULL;}
}
static inline void hfx_f_loss(HfxForensicPool *p,unsigned flags,uint64_t bytes){
    atomic_fetch_or_explicit(&p->integrity,flags,memory_order_relaxed);
    atomic_fetch_add_explicit(&p->lost_bytes,bytes,memory_order_relaxed);
}
/* Capture-side admission. Bounded probes, no waiting for consumers. A miss
 * is an evidence failure, not permission to stop ordinary detection. */
static inline bool hfx_f_publish(HfxForensicPool *p,const HfxForensicMeta *m,
                                 const uint8_t *bytes,HfxForensicRef *out){
    if(out)*out=(HfxForensicRef){0};
    if(!p||!p->slots)return false;
    if(!m||!out||!m->sequence||!m->mode_epoch||m->available_len>p->frame_bytes||
       (m->available_len&&!bytes)){
        hfx_f_loss(p,HFX_F_BAD_INPUT,m?m->available_len:0);
        atomic_fetch_add_explicit(&p->rejected,1,memory_order_relaxed);return false;
    }
    /* Preserve all available bytes even if declared lengths/clocks are bad. */
    unsigned flags=0;
    if(!m->wire_len||m->captured_len>m->wire_len||m->available_len>m->captured_len)flags|=HFX_F_BAD_INPUT;
    if(m->captured_len<m->wire_len)flags|=HFX_F_TRUNCATED;
    if(m->available_len<m->captured_len)flags|=HFX_F_PARTIAL;
    if(!m->receive_utc_ns||!m->receive_mono_ns||(m->original_required&&!m->original_present))flags|=HFX_F_CLOCK;
    uint32_t start=(uint32_t)(atomic_fetch_add_explicit(&p->cursor,1,memory_order_relaxed)%p->capacity);
    for(uint32_t j=0;j<p->probe_limit;j++){
        uint32_t i=(start+j)%p->capacity;HfxForensicSlot *s=&p->slots[i];
        uint64_t old=atomic_load_explicit(&s->control,memory_order_acquire);
        if((old&HFX_F_MASK)||(old>>5)==HFX_F_GEN_MAX)continue;
        uint64_t gen=(old>>5)+1u;
        if(!atomic_compare_exchange_strong_explicit(&s->control,&old,(gen<<5)|HFX_F_WRITING,
                    memory_order_acq_rel,memory_order_acquire))continue;
        s->meta=*m;s->flags=flags;
        if(m->available_len)memcpy(p->bytes+(size_t)i*p->frame_bytes,bytes,m->available_len);
        if(flags)hfx_f_loss(p,flags,0); /* missing-source bytes not counted as lost pool bytes */
        atomic_fetch_add_explicit(&p->stored,1,memory_order_relaxed);
        atomic_store_explicit(&s->control,(gen<<5)|UINT64_C(5),memory_order_release);
        *out=(HfxForensicRef){i,gen};return true;
    }
    hfx_f_loss(p,HFX_F_FULL,m->available_len);
    atomic_fetch_add_explicit(&p->rejected,1,memory_order_relaxed);return false;
}
/* Reference discovery is a bounded cold/consumer scan, not a FIFO. */
static inline bool hfx_f_pending(const HfxForensicPool *p,uint32_t slot,unsigned role,HfxForensicRef *out){
    if(!out)return false;
    *out=(HfxForensicRef){0};
    if(!p||!p->slots||slot>=p->capacity||role>1)return false;
    uint64_t c=atomic_load_explicit(&p->slots[slot].control,memory_order_acquire);
    if(((c>>(role*2u))&3u)!=HFX_F_PENDING)return false;
    *out=(HfxForensicRef){slot,c>>5};return true;
}
static inline bool hfx_f_claim(HfxForensicPool *p,HfxForensicRef ref,unsigned role,HfxForensicLease *out){
    if(!out)return false;
    memset(out,0,sizeof *out);
    if(!p||!p->slots||ref.slot>=p->capacity||!ref.generation||role>1)return false;
    HfxForensicSlot *s=&p->slots[ref.slot];unsigned shift=role*2u;
    uint64_t old=atomic_load_explicit(&s->control,memory_order_acquire);
    while((old>>5)==ref.generation&&((old>>shift)&3u)==HFX_F_PENDING){
        uint64_t next=(old&~(UINT64_C(3)<<shift))|(UINT64_C(2)<<shift);
        if(atomic_compare_exchange_strong_explicit(&s->control,&old,next,memory_order_acq_rel,memory_order_acquire)){
            out->ref=ref;out->role=role;out->meta=s->meta;out->flags=s->flags;
            out->bytes=p->bytes+(size_t)ref.slot*p->frame_bytes;return true;
        }
    }
    return false;
}
/* Only the role owner may finish. FINISHING holds capacity until accounting
 * completes; duplicate/stale finishes cannot change counters or release a
 * newer generation. A failed sink permits reuse only after sticky failure
 * accounting. The caller must not access the lease bytes after this call. */
static inline bool hfx_f_finish(HfxForensicPool *p,HfxForensicRef ref,unsigned role,bool durable){
    if(!p||!p->slots||ref.slot>=p->capacity||!ref.generation||role>1)return false;
    HfxForensicSlot *s=&p->slots[ref.slot];unsigned shift=role*2u;
    uint64_t old=atomic_load_explicit(&s->control,memory_order_acquire);
    while((old>>5)==ref.generation&&((old>>shift)&3u)==HFX_F_HELD){
        uint64_t next=old|(UINT64_C(1)<<shift);
        if(!atomic_compare_exchange_strong_explicit(&s->control,&old,next,memory_order_acq_rel,memory_order_acquire))continue;
        if(role==HFX_F_NDR)atomic_fetch_add_explicit(&p->ndr_done,1,memory_order_relaxed);
        else if(durable)atomic_fetch_add_explicit(&p->durable,1,memory_order_relaxed);
        else{
            hfx_f_loss(p,HFX_F_STORAGE,s->meta.available_len);
            atomic_fetch_add_explicit(&p->failed,1,memory_order_relaxed);
        }
        atomic_fetch_and_explicit(&s->control,~(UINT64_C(3)<<shift),memory_order_release);
        return true;
    }
    return false;
}
/* Invoke only after producers and consumers stop. Completeness here is a
 * pool-level invariant, not a signed evidence or legal admissibility verdict. */
static inline bool hfx_f_complete(const HfxForensicPool *p){
    if(!p||!p->slots||atomic_load(&p->integrity)||atomic_load(&p->rejected)||atomic_load(&p->failed))return false;
    uint64_t n=atomic_load(&p->stored);
    if(n!=atomic_load(&p->ndr_done)||n!=atomic_load(&p->durable))return false;
    for(uint32_t i=0;i<p->capacity;i++)if(atomic_load(&p->slots[i].control)&HFX_F_MASK)return false;
    return true;
}
#endif
