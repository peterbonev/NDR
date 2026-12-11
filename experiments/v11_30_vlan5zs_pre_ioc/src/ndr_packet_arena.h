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
typedef struct { HfxArena arena; size_t slots_off; uint32_t capacity; } HfxPacketArena;
typedef struct {
    HfxArena arena;
    size_t buckets_off,fallback_off,bits_off,summary_off;
    uint32_t bitmap_words,summary_words;
} HfxSortArena;
typedef _Atomic uint_fast64_t HfxSortWord;
static inline Slot *hfx_packet_slots(const HfxPacketArena *a){return (Slot *)(a->arena.base+a->slots_off);}
static inline bool hfx_packet_layout(uint32_t cap,size_t *off,size_t *end){
    *end=_Alignof(max_align_t);
    return cap>=1024&&cap<=HFX_PACKET_CAP_MAX&&!(cap&(cap-1u))&&hfx_arena_place(end,cap,sizeof(Slot),_Alignof(Slot),off);
}
static inline bool hfx_packet_layout_valid(const HfxPacketArena*a){
    size_t off,end;
    return a&&hfx_packet_layout(a->capacity,&off,&end)&&a->slots_off==off&&a->arena.bytes==end&&
        hfx_arena_range(&a->arena,off,(size_t)a->capacity*sizeof(Slot),_Alignof(Slot));
}
static inline void hfx_packet_end(HfxPacketArena*a){if(a){hfx_arena_end(&a->arena);*a=(HfxPacketArena){0};}}
static inline bool hfx_packet_init(HfxPacketArena*a,uint32_t cap){
    size_t off,end;
    if(!a||a->arena.base||!hfx_packet_layout(cap,&off,&end)||!hfx_arena_init(&a->arena,1,end))return false;
    a->slots_off=off;a->capacity=cap;
    for(uint32_t i=0;i<cap;i++)if(!ns_init(&hfx_packet_slots(a)[i].lease)){hfx_packet_end(a);return false;}
    return true;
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
