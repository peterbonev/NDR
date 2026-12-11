#ifndef HFX_NDR_OFFLINE_WATERMARK_H
#define HFX_NDR_OFFLINE_WATERMARK_H
/* Offline-only candidate. Cold preflight establishes a complete, immutable
 * ordered metadata index; no packet bytes copied by this component.
 * Source-local input ordinals remain evidence identity. Global rank is a
 * separate ordering key, not a receive sequence or forensic identifier.
 * One producer owns each source cursor. Admission is ordered by global rank
 * (logically serialized); parsing and dual-track analysis can run in parallel.
 * No claim of live ordering, unknown future timestamps or lossless arbitrary
 * input without a complete preflight index. */
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#define HFX_WM_SOURCES 8u
#define HFX_WM_EOF UINT64_MAX
#define HFX_WM_SECOND UINT64_C(1000000000)
typedef struct {uint64_t event_ns, ordinal, offset;uint32_t source, caplen, wirelen;} HfxWmEntry;
typedef struct {uint64_t high;bool seen;} HfxWmLate;
/* Track-specific late flags. Boundary is inclusive: exactly W late is OK.
 * A late record does not decrease the observed source maximum. Caller must
 * conserve it as HOLD with original source/offset, outside normal flow/IOC. */
static inline unsigned hfx_wm_late(HfxWmLate*s,uint64_t ns,const uint64_t windows[2]){
    unsigned mask=0;
    if(s->seen&&ns<s->high){uint64_t d=s->high-ns;for(unsigned t=0;t<2;t++)if(d>windows[t])mask|=1u<<t;}
    if(!s->seen||ns>s->high)s->high=ns;
    s->seen=true;return mask;
}
static inline int hfx_wm_entry_cmp(const void*av,const void*bv){
    const HfxWmEntry*a=av,*b=bv;
    if(a->event_ns!=b->event_ns)return a->event_ns<b->event_ns?-1:1;
    if(a->source!=b->source)return a->source<b->source?-1:1;
    if(a->ordinal!=b->ordinal)return a->ordinal<b->ordinal?-1:1;
    return 0;
}
typedef struct {const uint64_t *ranks;size_t count;_Atomic size_t pos;_Atomic bool pressure;} HfxWmSource;
typedef struct {const HfxWmEntry *ordered;size_t count;unsigned sources;uint64_t windows[2];HfxWmSource source[HFX_WM_SOURCES];} HfxWm;
typedef struct {const HfxWmEntry *ordered;size_t count;uint64_t frontier,cutoff[2];bool valid[2],pressure,done;} HfxWmView;
/* Cold init: caller owns immutable arrays until all workers join. Validate
 * every rank belongs to exactly one source and the ordered index has strict
 * keys. Caller must independently certify completeness, unique input ordinal
 * and source offset integrity against the immutable original capture. */
static inline bool hfx_wm_init(HfxWm*w,const HfxWmEntry*entries,size_t n,unsigned sources,
                               const uint64_t*const ranks[],const size_t counts[],const uint64_t windows[2]){
    if(!w||(!entries&&n)||n>=HFX_WM_EOF||!sources||sources>HFX_WM_SOURCES||!ranks||!counts||!windows||windows[0]>windows[1])return false;
    size_t seen[HFX_WM_SOURCES]={0};
    for(size_t i=0;i<n;i++){
        const HfxWmEntry*e=&entries[i];unsigned s=e->source;
        if(s>=sources||!e->ordinal||!e->wirelen||e->caplen>e->wirelen||e->offset>UINT64_MAX-e->caplen||
           (i&&hfx_wm_entry_cmp(&entries[i-1],e)>=0)||!ranks[s]||seen[s]>=counts[s]||ranks[s][seen[s]++]!=(uint64_t)i+1)return false;
    }
    for(unsigned s=0;s<sources;s++)if(seen[s]!=counts[s])return false;
    w->ordered=entries;w->count=n;w->sources=sources;w->windows[0]=windows[0];w->windows[1]=windows[1];
    for(unsigned s=0;s<sources;s++){
        HfxWmSource*p=&w->source[s];p->ranks=ranks[s];p->count=counts[s];atomic_init(&p->pos,0);atomic_init(&p->pressure,false);
        if(!atomic_is_lock_free(&p->pos)||!atomic_is_lock_free(&p->pressure))return false;
    }return true;
}
static inline uint64_t hfx_wm_head(const HfxWm*w,unsigned source){
    if(!w||source>=w->sources)return 0;
    const HfxWmSource*s=&w->source[source];size_t p=atomic_load_explicit(&s->pos,memory_order_acquire);
    return p<s->count?s->ranks[p]:HFX_WM_EOF;
}
/* Monotone cursors imply a mixed-time snapshot can only underestimate the
 * current frontier. It cannot admit an unpublished rank or skip a source.
 * EOF is per source, not a global maximum timestamp. */
static inline HfxWmView hfx_wm_view(const HfxWm*w){
    HfxWmView v={.ordered=w->ordered,.count=w->count,.frontier=HFX_WM_EOF};
    for(unsigned s=0;s<w->sources;s++){
        uint64_t r=hfx_wm_head(w,s);if(r<v.frontier)v.frontier=r;
        if(atomic_load_explicit(&w->source[s].pressure,memory_order_acquire))v.pressure=true;
    }
    v.done=v.frontier==HFX_WM_EOF;
    if(!v.done){uint64_t event=w->ordered[v.frontier-1].event_ns;
        for(unsigned t=0;t<2;t++)if(event>=w->windows[t]){v.valid[t]=true;v.cutoff[t]=event-w->windows[t];}}
    return v;
}
static inline bool hfx_wm_turn(const HfxWm*w,unsigned source,uint64_t rank){
    return rank&&rank!=HFX_WM_EOF&&hfx_wm_head(w,source)==rank&&hfx_wm_view(w).frontier==rank;
}
/* Called ONLY by the owner after slot+directory publication succeeds.
 * No cursor advancement on failed reservation, read, decode or publish.
 * CAS is defensive against a duplicate/incorrect completion. */
static inline bool hfx_wm_published(HfxWm*w,unsigned source,uint64_t rank){
    if(!w||source>=w->sources||!hfx_wm_turn(w,source,rank))return false;
    HfxWmSource*s=&w->source[source];size_t p=atomic_load_explicit(&s->pos,memory_order_relaxed);
    if(p>=s->count||s->ranks[p]!=rank)return false;
    bool ok=atomic_compare_exchange_strong_explicit(&s->pos,&p,p+1,memory_order_release,memory_order_relaxed);
    if(ok)atomic_store_explicit(&s->pressure,false,memory_order_release);
    return ok;
}
/* Only current admission owner sets pressure. It must not hold an unpublished
 * slot while waiting for a frame. Clear after successful publication. */
static inline bool hfx_wm_pressure(HfxWm*w,unsigned source,uint64_t rank){
    if(!w||!hfx_wm_turn(w,source,rank))return false;
    atomic_store_explicit(&w->source[source].pressure,true,memory_order_release);return true;
}
/* Caller uses one immutable snapshot for a scan; rank is a separate verified
 * offline order key, and event_ns must match the preflight index. Pressure
 * relaxes the delay only for certified older ranks, never beyond frontier. */
static inline bool hfx_wm_eligible(HfxWmView v,unsigned track,uint64_t rank,uint64_t event_ns){
    return track<2&&rank&&rank<=v.count&&rank<v.frontier&&v.ordered&&v.ordered[rank-1].event_ns==event_ns&&
        (v.done||v.pressure||(v.valid[track]&&event_ns<=v.cutoff[track]));
}
#endif
