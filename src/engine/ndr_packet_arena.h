#ifndef HFX_NDR_PACKET_ARENA_H
#define HFX_NDR_PACKET_ARENA_H
/* Fixed typed volatile storage. Only the owning directory holds native base
 * addresses. Atomic records are not relocated while in use. Registration and
 * destruction are cold; existing lease and wheel state machines are unchanged. */
#include "binding.h"
#include "ndr_frame_pool.h"
#include "ndr_slab_directory.h"
#include <stdatomic.h>
#include <string.h>
#define HFX_SORT_BUCKETS 64u
#define HFX_PACKET_CAP_MAX (1u<<22)
typedef struct {
    NdrSlotLease lease;
    PacketRecord r;
    NzVerdict verdict;
    uint64_t raw_source_offset;
} Slot;
typedef struct {
    atomic_uint_fast64_t epoch;
    atomic_uint writers,readers,active;
} TimeBucket;
typedef struct {
    HfxArena arena;
    size_t slots_off, free_off;
    uint32_t capacity, free_words;
    size_t summary_off[3];
    uint32_t summary_words[3], levels;
    _Atomic uint32_t free_count, retired;
    _Atomic uint64_t cursor, word_visits, full_rejects, scan_retries, errors;
} HfxPacketArena;
typedef _Atomic uint64_t HfxPacketFreeWord;
typedef struct {
    HfxArena arena;
    size_t buckets_off,fallback_off,bits_off,summary_off;
    uint32_t bitmap_words,summary_words;
} HfxSortArena;
typedef _Atomic uint_fast64_t HfxSortWord;
static inline Slot *hfx_packet_slots(const HfxPacketArena *a){return (Slot *)(a->arena.base+a->slots_off);}
static inline HfxPacketFreeWord *hfx_packet_free_bits(const HfxPacketArena *a){
    return (HfxPacketFreeWord *)(a->arena.base+a->free_off);
}
/* Up to four 64-way levels: 2^22 slots -> 65536/1024/16/1 words. */
#define HFX_PA_LEVELS 4u
#define HFX_PA_ATTEMPTS 16u
#ifndef HFX_PA_TEST_SYNC
#define HFX_PA_TEST_SYNC(stage,level,word,nonempty) ((void)0)
#endif
typedef enum { HFX_PA_OK, HFX_PA_NO_CREDIT, HFX_PA_RETRY, HFX_PA_ERROR } HfxPacketAlloc;
static inline HfxPacketFreeWord *hfx_pa_level(const HfxPacketArena*a,unsigned l){
    return l?(HfxPacketFreeWord *)(a->arena.base+a->summary_off[l-1]):hfx_packet_free_bits(a);
}
static inline uint32_t hfx_pa_words(const HfxPacketArena*a,unsigned l){return l?a->summary_words[l-1]:a->free_words;}
static inline bool hfx_pa_layout(HfxPacketArena*a,uint32_t cap,size_t *end){
    *end=_Alignof(max_align_t);
    if(cap<1024||cap>HFX_PACKET_CAP_MAX||(cap&(cap-1u)))return false;
    a->capacity=cap;a->free_words=cap/64u;a->levels=1;
    if(!hfx_arena_place(end,cap,sizeof(Slot),_Alignof(Slot),&a->slots_off)||
       !hfx_arena_place(end,a->free_words,sizeof(HfxPacketFreeWord),_Alignof(HfxPacketFreeWord),&a->free_off))return false;
    uint32_t n=a->free_words;
    while(n>1){unsigned l=a->levels-1;if(l>=3)return false;n=(n+63u)/64u;a->summary_words[l]=n;
        if(!hfx_arena_place(end,n,sizeof(HfxPacketFreeWord),_Alignof(HfxPacketFreeWord),&a->summary_off[l]))return false;
        a->levels++;}
    return true;
}
static inline bool hfx_packet_layout(uint32_t cap,size_t *off,size_t *end){
    HfxPacketArena x={0};if(!hfx_pa_layout(&x,cap,end))return false;*off=x.slots_off;return true;
}
static inline bool hfx_packet_layout_valid(const HfxPacketArena*a){
    HfxPacketArena x={0};size_t end;
    if(!a||!hfx_pa_layout(&x,a->capacity,&end)||a->arena.bytes!=end||a->slots_off!=x.slots_off||a->free_off!=x.free_off||a->free_words!=x.free_words||a->levels!=x.levels)return false;
    for(unsigned l=0;l<3;l++)if(a->summary_off[l]!=x.summary_off[l]||a->summary_words[l]!=x.summary_words[l])return false;
    return hfx_arena_range(&a->arena,a->slots_off,(size_t)a->capacity*sizeof(Slot),_Alignof(Slot));
}
static inline void hfx_packet_end(HfxPacketArena*a){if(a){hfx_arena_end(&a->arena);*a=(HfxPacketArena){0};}}
static inline bool hfx_packet_init(HfxPacketArena*a,uint32_t cap){
    size_t end;
    if(!a||a->arena.base||!hfx_pa_layout(a,cap,&end)||!hfx_arena_init(&a->arena,1,end))return false;
    for(uint32_t i=0;i<cap;i++)if(!ns_init(&hfx_packet_slots(a)[i].lease)){hfx_packet_end(a);return false;}
    for(unsigned l=0;l<a->levels;l++){
        uint32_t children=l?hfx_pa_words(a,l-1):cap;
        for(uint32_t w=0;w<hfx_pa_words(a,l);w++){
            unsigned n=children-w*64u;if(n>64)n=64;
            atomic_init(&hfx_pa_level(a,l)[w],n==64?UINT64_MAX:(UINT64_C(1)<<n)-1);}}
    atomic_init(&a->free_count,cap);atomic_init(&a->retired,0);atomic_init(&a->cursor,0);
    atomic_init(&a->word_visits,0);atomic_init(&a->full_rejects,0);atomic_init(&a->scan_retries,0);atomic_init(&a->errors,0);
    if(!atomic_is_lock_free(&a->free_count)||!atomic_is_lock_free(&a->retired)||!atomic_is_lock_free(&a->cursor)||!atomic_is_lock_free(&hfx_pa_level(a,0)[0])){hfx_packet_end(a);return false;}
    return true;
}
/* SC reconciliation: publish the child's current nonempty predicate, then
 * recheck the child. Every mutation reconciles all ancestors before return.
 * Concurrent readers may see stale hints, never use hints as ownership.
 * CAS/reconciliation retries are lock-free, not wait-free. */
static inline void hfx_pa_sync(HfxPacketArena*a,unsigned l,uint32_t w){
    for(;l+1<a->levels;l++){
        HfxPacketFreeWord *child=&hfx_pa_level(a,l)[w], *parent=&hfx_pa_level(a,l+1)[w/64u];
        uint64_t bit=UINT64_C(1)<<(w%64u);
        for(;;){bool nonempty=atomic_load(child)!=0;
            HFX_PA_TEST_SYNC(0,l,w,nonempty);
            if(nonempty)atomic_fetch_or(parent,bit);else atomic_fetch_and(parent,~bit);
            HFX_PA_TEST_SYNC(1,l,w,nonempty);
            if((atomic_load(child)!=0)==nonempty)break;}
        w/=64u;
    }
}
static inline unsigned hfx_pa_select(uint64_t bits,unsigned start){
    uint64_t tail=bits&(UINT64_MAX<<start);return (unsigned)__builtin_ctzll(tail?tail:bits);
}
/* Separate no available credit (possibly in-flight) from transient stale
 * hints and structural errors. No-credit path reads no bitmap words. A
 * search attempt descends at most four words; at most 16 attempts per call. */
static inline HfxPacketAlloc hfx_packet_try(HfxPacketArena*a,NdrSlotToken*t,int*out){
    if(!t||!out)return HFX_PA_ERROR;
    t->generation=0;*out=-1;
    if(!a||!a->arena.base)return HFX_PA_ERROR;
    uint32_t free=atomic_load(&a->free_count);
    do {if(!free){atomic_fetch_add(&a->full_rejects,1);return HFX_PA_NO_CREDIT;}}
    while(!atomic_compare_exchange_weak(&a->free_count,&free,free-1));
    uint64_t cursor=atomic_fetch_add(&a->cursor,1);
    for(unsigned attempt=0;attempt<HFX_PA_ATTEMPTS;attempt++){
        uint32_t w=0;
        for(unsigned l=a->levels;l-- >0;){
            HfxPacketFreeWord *cell=&hfx_pa_level(a,l)[w];
            atomic_fetch_add_explicit(&a->word_visits,1,memory_order_relaxed);
            uint64_t old=atomic_load(cell);
            if(!old){hfx_pa_sync(a,l,w);break;}
            unsigned b=hfx_pa_select(old,(unsigned)((cursor+attempt)>>(6u*l))&63u);
            if(l){w=w*64u+b;continue;}
            uint64_t bit=UINT64_C(1)<<b;
            if(!atomic_compare_exchange_strong(cell,&old,old&~bit))break;
            hfx_pa_sync(a,0,w);
            uint32_t ix=w*64u+b;
            if(ns_reserve(&hfx_packet_slots(a)[ix].lease,t)!=NS_OK){atomic_fetch_add(&a->errors,1);return HFX_PA_ERROR;}
            *out=(int)ix;return HFX_PA_OK;
        }
    }
    atomic_fetch_add(&a->free_count,1);atomic_fetch_add(&a->scan_retries,1);return HFX_PA_RETRY;
}
/* Compatibility only; production caller must use typed result. */
static inline int hfx_packet_reserve(HfxPacketArena*a,NdrSlotToken*t){int ix;return hfx_packet_try(a,t,&ix)==HFX_PA_OK?ix:-1;}
static inline NdrSlotResult hfx_packet_release(HfxPacketArena*a,uint32_t ix,NdrSlotToken t,bool cancel){
    if(!a||!a->arena.base||ix>=a->capacity)return NS_DENY;
    NdrSlotLease*l=&hfx_packet_slots(a)[ix].lease;
    NdrSlotResult r=cancel?ns_cancel(l,t):ns_recycle(l,t);if(r!=NS_OK)return r;
    if(t.generation==NS_GEN_MAX){atomic_fetch_add(&a->retired,1);return NS_OK;}
    uint64_t bit=UINT64_C(1)<<(ix&63u);
    uint64_t old=atomic_fetch_or(&hfx_packet_free_bits(a)[ix>>6],bit);
    if(old&bit){atomic_fetch_add(&a->errors,1);return NS_DENY;}
    hfx_pa_sync(a,0,ix>>6);atomic_fetch_add(&a->free_count,1);return NS_OK;
}
static inline bool hfx_packet_pool_clean(const HfxPacketArena*a){
    if(!hfx_packet_layout_valid(a)||atomic_load(&a->errors))return false;
    uint32_t free=0,retired=0;
    for(uint32_t i=0;i<a->capacity;i++){
        uint64_t w=atomic_load(&hfx_packet_slots(a)[i].lease.word);
        bool bit=(atomic_load(&hfx_packet_free_bits(a)[i>>6])>>(i&63u))&1u;
        if(ns_phase(w)!=NS_FREE||bit!=(ns_gen(w)!=NS_GEN_MAX))return false;
        if(bit)free++;else retired++;}
    for(unsigned l=1;l<a->levels;l++)for(uint32_t w=0;w<hfx_pa_words(a,l);w++){
        uint64_t expected=0;for(unsigned b=0;b<64&&w*64u+b<hfx_pa_words(a,l-1);b++)if(atomic_load(&hfx_pa_level(a,l-1)[w*64u+b]))expected|=UINT64_C(1)<<b;
        if(atomic_load(&hfx_pa_level(a,l)[w])!=expected)return false;}
    return free==atomic_load(&a->free_count)&&retired==atomic_load(&a->retired)&&free+retired==a->capacity;
}
static inline bool hfx_sd_packet(HfxSlabDirectory*d,HfxPacketArena*a){
    if(!hfx_packet_layout_valid(a))return false;
    HfxSlabRegion r={a->slots_off,a->capacity,sizeof(Slot),_Alignof(Slot),HFX_SD_PACKET_SLOT,HFX_SD_SHARED};
    return hfx_sd_register(d,&a->arena,&r,1);
}
static inline bool hfx_sd_frames(HfxSlabDirectory*d,HfxFramePool*p){
    if(!hfx_fp_layout_valid(p))return false;
    HfxSlabRegion r={p->blocks_off,p->capacity,sizeof(HfxFrameBlock),_Alignof(HfxFrameBlock),HFX_SD_FRAME_BLOCK,HFX_SD_SHARED};
    return hfx_sd_register(d,&p->arena,&r,1);
}
/* Flat typed arrays: bucket index * words + word index. No per-bucket
 * pointers, no per-bucket allocations. Hot accessors require valid indices. */
static inline TimeBucket*hfx_sort_bucket(const HfxSortArena*a,unsigned b){return (TimeBucket *)(a->arena.base+a->buckets_off)+b;}
static inline HfxSortWord*hfx_sort_fallback(const HfxSortArena*a){return (HfxSortWord *)(a->arena.base+a->fallback_off);}
static inline HfxSortWord*hfx_sort_bits(const HfxSortArena*a,unsigned b){return (HfxSortWord *)(a->arena.base+a->bits_off)+(size_t)b*a->bitmap_words;}
static inline HfxSortWord*hfx_sort_summary(const HfxSortArena*a,unsigned b){return (HfxSortWord *)(a->arena.base+a->summary_off)+(size_t)b*a->summary_words;}
static inline bool hfx_sort_layout(HfxSortArena*a,uint32_t cap,size_t*end){
    if(cap<1024||cap>HFX_PACKET_CAP_MAX||(cap&(cap-1u)))return false;
    a->bitmap_words=cap/64u;a->summary_words=(a->bitmap_words+63u)/64u;*end=_Alignof(max_align_t);
    return hfx_arena_place(end,HFX_SORT_BUCKETS,sizeof(TimeBucket),_Alignof(TimeBucket),&a->buckets_off)&&
        hfx_arena_place(end,a->bitmap_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),&a->fallback_off)&&
        hfx_arena_place(end,(size_t)HFX_SORT_BUCKETS*a->bitmap_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),&a->bits_off)&&
        hfx_arena_place(end,(size_t)HFX_SORT_BUCKETS*a->summary_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),&a->summary_off);
}
static inline bool hfx_sort_layout_valid(const HfxSortArena*a){
    HfxSortArena x={0};size_t end;
    return a&&a->bitmap_words<=HFX_PACKET_CAP_MAX/64u&&hfx_sort_layout(&x,a->bitmap_words*64u,&end)&&
        a->arena.bytes==end&&a->buckets_off==x.buckets_off&&a->fallback_off==x.fallback_off&&
        a->bits_off==x.bits_off&&a->summary_off==x.summary_off&&a->summary_words==x.summary_words&&
        hfx_arena_range(&a->arena,x.buckets_off,HFX_SORT_BUCKETS*sizeof(TimeBucket),_Alignof(TimeBucket));
}
static inline void hfx_sort_end(HfxSortArena*a){if(a){hfx_arena_end(&a->arena);*a=(HfxSortArena){0};}}
static inline bool hfx_sort_init(HfxSortArena*a,uint32_t cap){
    HfxSortArena x={0};size_t end;
    if(!a||a->arena.base||!hfx_sort_layout(&x,cap,&end)||!hfx_arena_init(&x.arena,1,end))return false;
    for(unsigned b=0;b<HFX_SORT_BUCKETS;b++){
        TimeBucket*t=hfx_sort_bucket(&x,b);atomic_init(&t->epoch,0);atomic_init(&t->writers,0);atomic_init(&t->readers,0);atomic_init(&t->active,0);
        for(uint32_t i=0;i<x.bitmap_words;i++)atomic_init(&hfx_sort_bits(&x,b)[i],0);
        for(uint32_t i=0;i<x.summary_words;i++)atomic_init(&hfx_sort_summary(&x,b)[i],0);
    }
    for(uint32_t i=0;i<x.bitmap_words;i++)atomic_init(&hfx_sort_fallback(&x)[i],0);
    if(!atomic_is_lock_free(&hfx_sort_bucket(&x,0)->epoch)||!atomic_is_lock_free(&hfx_sort_bucket(&x,0)->writers)||
       !atomic_is_lock_free(&hfx_sort_fallback(&x)[0])){hfx_sort_end(&x);return false;}
    *a=x;return true;
}
static inline bool hfx_sd_sort(HfxSlabDirectory*d,HfxSortArena*a,unsigned shard){
    if(!hfx_sort_layout_valid(a)||shard==HFX_SD_SHARED)return false;
    HfxSlabRegion r[]={
        {a->buckets_off,HFX_SORT_BUCKETS,sizeof(TimeBucket),_Alignof(TimeBucket),HFX_SD_WHEEL_BUCKET,shard},
        {a->fallback_off,a->bitmap_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),HFX_SD_FALLBACK_WORD,shard},
        {a->bits_off,(size_t)HFX_SORT_BUCKETS*a->bitmap_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),HFX_SD_WHEEL_WORD,shard},
        {a->summary_off,(size_t)HFX_SORT_BUCKETS*a->summary_words,sizeof(HfxSortWord),_Alignof(HfxSortWord),HFX_SD_WHEEL_SUMMARY,shard}};
    return hfx_sd_register(d,&a->arena,r,sizeof r/sizeof r[0]);
}
#endif
