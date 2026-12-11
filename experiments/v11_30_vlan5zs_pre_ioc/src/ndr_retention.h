#ifndef HFX_NDR_RETENTION_H
#define HFX_NDR_RETENTION_H
/* One exclusive capture writer per lane, many readers. No hot allocation.
 * Retain captured bytes, not reconstructed wire bytes. Monotonic receive time
 * only. 601 one-second buckets guarantee a 600-second minimum before reuse.
 * A held bucket pin prevents reuse; pressure rejects new data, never overwrites.
 * References are not pins. Read handles are exclusive and noncopyable by contract.
 * Directory and allocation lifetimes require external quiescence. */
#include "ndr_slab_directory.h"
#include <stdatomic.h>
#define HFX_RET_NS UINT64_C(1000000000)
#define HFX_RET_WINDOW (600u*HFX_RET_NS)
#define HFX_RET_BUCKETS 601u
#define HFX_RET_MASK UINT64_C(65535)
#define HFX_RET_BUSY UINT64_MAX
#define HFX_RET_EPOCH_MAX (UINT64_MAX>>16)
typedef struct {atomic_uint_fast64_t lease;atomic_uint count;uint32_t used;} HfxRetBucket;
typedef struct {
    uint64_t mono,utc,original,source_offset;
    uint32_t section,wire,cap,byte_at,dlt,iface;
} HfxRetRecord;
typedef struct {uint64_t admitted,bytes,truncated,invalid,late,record_full,byte_full,pinned,exhausted;} HfxRetStats;
typedef struct {
    HfxArena arena;size_t buckets,records,bytes;
    uint32_t per_records,per_bytes,owner;
    uint64_t last;HfxRetStats stats;
} HfxRetention;
typedef enum {HFX_RET_OK,HFX_RET_INVALID,HFX_RET_LATE,HFX_RET_RECORD_FULL,HFX_RET_BYTE_FULL,HFX_RET_PINNED,HFX_RET_EXHAUSTED} HfxRetStatus;
typedef struct {HfxRetention *lane;const HfxRetRecord *record;const uint8_t *data;uint64_t epoch;unsigned bucket;bool held;} HfxRetView;
static inline HfxRetBucket *hfx_ret_bucket(const HfxRetention*r,unsigned b){return (HfxRetBucket *)(r->arena.base+r->buckets)+b;}
static inline HfxRetRecord *hfx_ret_record(const HfxRetention*r,unsigned b,unsigned i){return (HfxRetRecord *)(r->arena.base+r->records)+(size_t)b*r->per_records+i;}
static inline uint8_t *hfx_ret_data(const HfxRetention*r,unsigned b){return r->arena.base+r->bytes+(size_t)b*r->per_bytes;}
static inline bool hfx_ret_layout(HfxRetention*r,uint32_t records,uint32_t bytes,size_t*end){
    if(!records||!bytes||(size_t)HFX_RET_BUCKETS>SIZE_MAX/records||(size_t)HFX_RET_BUCKETS>SIZE_MAX/bytes)return false;
    *end=_Alignof(max_align_t);r->per_records=records;r->per_bytes=bytes;
    return hfx_arena_place(end,HFX_RET_BUCKETS,sizeof(HfxRetBucket),_Alignof(HfxRetBucket),&r->buckets)&&
        hfx_arena_place(end,(size_t)HFX_RET_BUCKETS*records,sizeof(HfxRetRecord),_Alignof(HfxRetRecord),&r->records)&&
        hfx_arena_place(end,HFX_RET_BUCKETS,bytes,1,&r->bytes);
}
static inline bool hfx_ret_valid(const HfxRetention*r){
    HfxRetention x={0};size_t end;
    return r&&r->owner!=HFX_SD_SHARED&&hfx_ret_layout(&x,r->per_records,r->per_bytes,&end)&&r->arena.bytes==end&&
        r->buckets==x.buckets&&r->records==x.records&&r->bytes==x.bytes&&
        hfx_arena_range(&r->arena,x.buckets,HFX_RET_BUCKETS*sizeof(HfxRetBucket),_Alignof(HfxRetBucket));
}
static inline bool hfx_ret_init(HfxRetention*r,unsigned owner,uint32_t records,uint32_t bytes){
    HfxRetention x={0};size_t end;
    if(!r||r->arena.base||owner==HFX_SD_SHARED||!hfx_ret_layout(&x,records,bytes,&end)||!hfx_arena_init(&x.arena,1,end))return false;
    x.owner=owner;
    for(unsigned b=0;b<HFX_RET_BUCKETS;b++){HfxRetBucket*t=hfx_ret_bucket(&x,b);atomic_init(&t->lease,0);atomic_init(&t->count,0);}
    if(!atomic_is_lock_free(&hfx_ret_bucket(&x,0)->lease)||!atomic_is_lock_free(&hfx_ret_bucket(&x,0)->count)){hfx_arena_end(&x.arena);return false;}
    *r=x;return true;
}
static inline bool hfx_sd_retention(HfxSlabDirectory*d,HfxRetention*r){
    if(!hfx_ret_valid(r))return false;
    HfxSlabRegion v[]={
        {r->buckets,HFX_RET_BUCKETS,sizeof(HfxRetBucket),_Alignof(HfxRetBucket),HFX_SD_RET_BUCKET,r->owner},
        {r->records,(size_t)HFX_RET_BUCKETS*r->per_records,sizeof(HfxRetRecord),_Alignof(HfxRetRecord),HFX_SD_RET_RECORD,r->owner},
        {r->bytes,HFX_RET_BUCKETS,r->per_bytes,1,HFX_SD_RET_BYTES,r->owner}};
    return hfx_sd_register(d,&r->arena,v,3);
}
/* Saturating diagnostics: exhaustion is itself a qualification failure. */
static inline void hfx_ret_inc(uint64_t*v){if(*v!=UINT64_MAX)++*v;}
static inline HfxRetStatus hfx_ret_append(HfxRetention*r,const HfxSlabDirectory*d,HfxRetRecord rec,const uint8_t*data,HfxSlabRef*out){
    if(out)*out=(HfxSlabRef){0};
    if(!r||!r->arena.base)return HFX_RET_INVALID;
    const HfxSlabEntry*e=hfx_sd_get(d,r->arena.slab_id);
    if(!out||!e||e->arena.base!=r->arena.base||e->count!=3||e->region[1].kind!=HFX_SD_RET_RECORD||e->region[1].owner!=r->owner||!rec.mono||!rec.utc||!rec.wire||rec.cap>rec.wire||(rec.cap&&!data)){hfx_ret_inc(&r->stats.invalid);return HFX_RET_INVALID;}
    if(rec.mono<r->last){hfx_ret_inc(&r->stats.late);return HFX_RET_LATE;}
    r->last=rec.mono;
    if(rec.cap>r->per_bytes){hfx_ret_inc(&r->stats.byte_full);return HFX_RET_BYTE_FULL;}
    if(r->stats.admitted==UINT64_MAX||UINT64_MAX-r->stats.bytes<rec.cap){hfx_ret_inc(&r->stats.exhausted);return HFX_RET_EXHAUSTED;}
    /* Epoch 1 corresponds to second zero; zero is never a reference. */
    uint64_t epoch=rec.mono/HFX_RET_NS+1;
    unsigned b=(unsigned)(epoch%HFX_RET_BUCKETS);HfxRetBucket*t=hfx_ret_bucket(r,b);
    uint_fast64_t old=atomic_load(&t->lease);
    if((old>>16)!=epoch){
        if(old==HFX_RET_BUSY||(old&HFX_RET_MASK)||!atomic_compare_exchange_strong(&t->lease,&old,HFX_RET_BUSY)){hfx_ret_inc(&r->stats.pinned);return HFX_RET_PINNED;}
        atomic_store(&t->count,0);t->used=0;atomic_store(&t->lease,epoch<<16);
    }
    unsigned i=atomic_load(&t->count);
    if(i>=r->per_records){hfx_ret_inc(&r->stats.record_full);return HFX_RET_RECORD_FULL;}
    if(rec.cap>r->per_bytes-t->used){hfx_ret_inc(&r->stats.byte_full);return HFX_RET_BYTE_FULL;}
    if(!hfx_sd_issue(d,r->arena.slab_id,1,(size_t)b*r->per_records+i,epoch,out)){hfx_ret_inc(&r->stats.invalid);return HFX_RET_INVALID;}
    rec.byte_at=t->used;
    if(rec.cap)memcpy(hfx_ret_data(r,b)+rec.byte_at,data,rec.cap);
    *hfx_ret_record(r,b,i)=rec;t->used+=rec.cap;
    atomic_store_explicit(&t->count,i+1,memory_order_release);
    r->stats.admitted++;r->stats.bytes+=rec.cap;if(rec.cap<rec.wire)hfx_ret_inc(&r->stats.truncated);
    return HFX_RET_OK;
}
static inline bool hfx_ret_drop(HfxRetView*v){
    if(!v||!v->held)return false;
    HfxRetBucket*t=hfx_ret_bucket(v->lane,v->bucket);uint_fast64_t old=atomic_load(&t->lease);
    for(;;){if((old>>16)!=v->epoch||!(old&HFX_RET_MASK))return false;
        if(atomic_compare_exchange_weak(&t->lease,&old,old-1)){*v=(HfxRetView){0};return true;}}
}
/* New reads are restricted to the exact 600-second interval relative to a
 * caller-provided trusted monotonic now. Existing pins may outlive expiry. */
static inline bool hfx_ret_pin(HfxRetention*r,const HfxSlabDirectory*d,HfxSlabRef ref,uint64_t now,HfxRetView*v){
    if(!r||!r->arena.base||!r->per_records||!v||v->held||ref.address.slab_id!=r->arena.slab_id||ref.region!=1||ref.address.offset<r->records||ref.address.offset>SIZE_MAX||!ref.address.generation||ref.address.generation>=HFX_RET_EPOCH_MAX)return false;
    size_t delta=(size_t)ref.address.offset-r->records;
    if(delta%sizeof(HfxRetRecord))return false;
    size_t idx=delta/sizeof(HfxRetRecord),b=idx/r->per_records,i=idx%r->per_records;
    uint64_t epoch=ref.address.generation;
    if(b>=HFX_RET_BUCKETS||b!=epoch%HFX_RET_BUCKETS)return false;
    HfxRetBucket*t=hfx_ret_bucket(r,(unsigned)b);uint_fast64_t old=atomic_load(&t->lease);
    for(;;){if((old>>16)!=epoch||(old&HFX_RET_MASK)==HFX_RET_MASK)return false;
        if(atomic_compare_exchange_weak(&t->lease,&old,old+1))break;}
    *v=(HfxRetView){.lane=r,.epoch=epoch,.bucket=(unsigned)b,.held=true};
    if(i<atomic_load_explicit(&t->count,memory_order_acquire)){
        const HfxRetRecord*q=hfx_sd_resolve(d,ref,HFX_SD_RET_RECORD,r->owner,epoch,sizeof(HfxRetRecord));
        if(q==hfx_ret_record(r,(unsigned)b,(unsigned)i)&&q->mono<=now&&now-q->mono<HFX_RET_WINDOW&&q->mono/HFX_RET_NS+1==epoch&&q->byte_at<=r->per_bytes&&q->cap<=r->per_bytes-q->byte_at){v->record=q;v->data=hfx_ret_data(r,(unsigned)b)+q->byte_at;return true;}
    }
    (void)hfx_ret_drop(v);return false;
}
/* Caller has stopped all readers/writers and retired the directory entry. */
static inline bool hfx_ret_end(HfxRetention*r){
    if(!r||!r->arena.base)return false;
    for(unsigned b=0;b<HFX_RET_BUCKETS;b++)if(atomic_load(&hfx_ret_bucket(r,b)->lease)&HFX_RET_MASK)return false;
    hfx_arena_end(&r->arena);*r=(HfxRetention){0};return true;
}
#endif
