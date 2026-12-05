#ifndef HFX_NDR_FRAME_POOL_H
#define HFX_NDR_FRAME_POOL_H
/* HF-X NDR V11.18: bounded live frame-retention pool (C11).
 * No mmap, no file-backed payload, no FIFO queues, no kernel network replay.
 * A token encodes [35-bit generation][12-bit slot][16-bit intra-frame offset].
 * The top bit remains zero for signed off_t compatibility. A slot reaching
 * generation exhaustion is permanently removed (no ABA wrap).
 * Reference counts are acquired before references survive the capture slot.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <unistd.h>
#include "ndr_arena_ref.h"

#define HFX_FP_FRAME_BYTES 65536u
#define HFX_FP_MAX_GENERATION UINT64_C(0x7ffffffff)
#define HFX_FP_VFD (-2)
#define HFX_FP_FREE 0u
#define HFX_FP_WRITING 1u
#define HFX_FP_READY 2u
#define HFX_FP_RETIRED 3u
#define HFX_FP_MAX_WORDS 64u
#define HFX_FP_REF_MASK UINT64_C(0x0fffffff)

typedef struct {
    atomic_uint state;
    /* One atomic identity+lease word prevents stale-token ABA on reuse. */
    atomic_uint_fast64_t lease;
    atomic_uint_fast64_t generation;
    uint32_t length;
    unsigned char bytes[HFX_FP_FRAME_BYTES];
} HfxFrameBlock;
typedef struct {
    HfxArena arena;
    size_t blocks_off;
    uint32_t capacity;
    uint32_t mask_words;
    atomic_uint_fast64_t free_mask[HFX_FP_MAX_WORDS];
    atomic_uint free_count;
    atomic_bool pressure_active;
    atomic_uint_fast64_t cursor,stored,acquire_fail,oversized,read_fail,holds,live_blocks,peak_blocks;
    atomic_uint_fast64_t saturation_events,recovery_events,fast_full_rejects,claim_word_visits,retired_blocks;
} HfxFramePool;
static _Thread_local HfxFramePool *hfx_fp_active;
static inline HfxFrameBlock *hfx_fp_blocks(const HfxFramePool*p){return (HfxFrameBlock *)(p->arena.base+p->blocks_off);}
static inline bool hfx_fp_layout(uint32_t cap,size_t *off,size_t *end){
    *end=_Alignof(max_align_t);
    return cap&&cap<=4096&&hfx_arena_place(end,cap,sizeof(HfxFrameBlock),_Alignof(HfxFrameBlock),off);
}
static inline bool hfx_fp_layout_valid(const HfxFramePool*p){
    size_t off,end;
    return p&&hfx_fp_layout(p->capacity,&off,&end)&&p->blocks_off==off&&p->arena.bytes==end&&
        p->mask_words==(p->capacity+63u)/64u&&hfx_arena_range(&p->arena,off,(size_t)p->capacity*sizeof(HfxFrameBlock),_Alignof(HfxFrameBlock));
}
static bool hfx_fp_init(HfxFramePool *pool,uint32_t capacity){
    if(!pool||capacity==0||capacity>4096)return false;
    memset(pool,0,sizeof *pool);
    size_t off,end;
    if(!hfx_fp_layout(capacity,&off,&end)||!hfx_arena_init(&pool->arena,1,end))return false;
    pool->blocks_off=off;
    HfxFrameBlock *blocks=hfx_fp_blocks(pool);
    for(uint32_t i=0;i<capacity;i++){
        atomic_init(&blocks[i].state,HFX_FP_FREE);atomic_init(&blocks[i].lease,0);atomic_init(&blocks[i].generation,0);
    }
#define HFX_FP_INIT(F) atomic_init(&pool->F,0)
    HFX_FP_INIT(cursor);HFX_FP_INIT(stored);HFX_FP_INIT(acquire_fail);HFX_FP_INIT(oversized);HFX_FP_INIT(read_fail);HFX_FP_INIT(holds);HFX_FP_INIT(live_blocks);HFX_FP_INIT(peak_blocks);
    HFX_FP_INIT(saturation_events);HFX_FP_INIT(recovery_events);HFX_FP_INIT(fast_full_rejects);HFX_FP_INIT(claim_word_visits);HFX_FP_INIT(retired_blocks);
#undef HFX_FP_INIT
    pool->capacity=capacity;
    pool->mask_words=(capacity+63u)/64u;
    for(uint32_t w=0;w<pool->mask_words;w++){
        uint32_t count=capacity-w*64u;if(count>64u)count=64u;
        atomic_init(&pool->free_mask[w],count==64u?UINT64_MAX:((UINT64_C(1)<<count)-1u));
    }
    atomic_init(&pool->free_count,capacity);
    atomic_init(&pool->pressure_active,false);
    bool ok=atomic_is_lock_free(&blocks[0].state)&&
           atomic_is_lock_free(&pool->free_count)&&
           atomic_is_lock_free(&pool->free_mask[0])&&
           atomic_is_lock_free(&blocks[0].lease)&&
           atomic_is_lock_free(&blocks[0].generation);
    if(!ok){hfx_arena_end(&pool->arena);pool->capacity=0;}
    return ok;
}
static void hfx_fp_destroy(HfxFramePool *pool){if(!pool)return;hfx_arena_end(&pool->arena);pool->blocks_off=0;pool->capacity=0;}
static void hfx_fp_peak(HfxFramePool *p,uint64_t v){
    uint64_t was=atomic_load(&p->peak_blocks);
    while(was<v && !atomic_compare_exchange_weak(&p->peak_blocks,&was,v)){}
}
/* Offset zero is a valid start; token zero is an INVALID reference. */
static uint64_t hfx_fp_pack(uint64_t gen,uint32_t index,uint32_t off){
    return (gen<<28)|((uint64_t)index<<16)|off;
}
static bool hfx_fp_unpack(const HfxFramePool *p,uint64_t ref,uint32_t *index,uint32_t *offset,uint64_t *gen){
    if(!p||!ref)return false;
    *index=(uint32_t)((ref>>16)&UINT64_C(0xfff));
    *offset=(uint32_t)(ref&UINT64_C(0xffff));
    *gen=ref>>28;
    return *index<p->capacity && *gen>0;
}
/* Reserve free capacity before touching directory words: the exhausted path
 * is O(1), not a 4096-block scan per packet. Bitmap claims are CAS (no queue).
 * A retired generation does not reenter the free directory.
 */
static bool hfx_fp_reserve(HfxFramePool *p){
    unsigned n=atomic_load_explicit(&p->free_count,memory_order_acquire);
    while(n){
        if(atomic_compare_exchange_weak_explicit(&p->free_count,&n,n-1u,
                                                 memory_order_acq_rel,memory_order_acquire))return true;
    }
    atomic_fetch_add_explicit(&p->acquire_fail,1,memory_order_relaxed);
    atomic_fetch_add_explicit(&p->fast_full_rejects,1,memory_order_relaxed);
    bool old=false;
    if(atomic_compare_exchange_strong_explicit(&p->pressure_active,&old,true,
                                               memory_order_acq_rel,memory_order_relaxed))
        atomic_fetch_add_explicit(&p->saturation_events,1,memory_order_relaxed);
    return false;
}
static void hfx_fp_release_capacity(HfxFramePool *p,unsigned ix){
    uint32_t word=ix>>6;uint64_t bit=UINT64_C(1)<<(ix&63u);
    atomic_fetch_or_explicit(&p->free_mask[word],bit,memory_order_release);
    atomic_fetch_add_explicit(&p->free_count,1,memory_order_release);
    bool old=true;
    if(atomic_compare_exchange_strong_explicit(&p->pressure_active,&old,false,
                                               memory_order_acq_rel,memory_order_relaxed))
        atomic_fetch_add_explicit(&p->recovery_events,1,memory_order_relaxed);
}
static uint64_t hfx_fp_store(HfxFramePool *p,const void *frame,uint32_t len){
    if(!p||!p->arena.base||!frame||!len)return 0;
    if(len>HFX_FP_FRAME_BYTES){atomic_fetch_add(&p->oversized,1);return 0;}
    for(;;){
        if(!hfx_fp_reserve(p))return 0;
        unsigned start=(unsigned)(atomic_fetch_add_explicit(&p->cursor,1,memory_order_relaxed)%p->mask_words);
        uint32_t index=UINT32_MAX;
        for(uint32_t n=0;n<p->mask_words && index==UINT32_MAX;n++){
            uint32_t wi=(start+n)%p->mask_words;
            uint64_t old=atomic_load_explicit(&p->free_mask[wi],memory_order_acquire);
            atomic_fetch_add_explicit(&p->claim_word_visits,1,memory_order_relaxed);
            while(old){
                unsigned bit=(unsigned)__builtin_ctzll(old);
                uint64_t mask=UINT64_C(1)<<bit;
                if(atomic_compare_exchange_weak_explicit(&p->free_mask[wi],&old,old&~mask,
                                                         memory_order_acq_rel,memory_order_acquire)){
                    index=(wi<<6)+bit;
                    break;
                }
            }
        }
        if(index==UINT32_MAX){
            /* Defensive fail-closed accounting on a corrupt directory. */
            atomic_fetch_add_explicit(&p->free_count,1,memory_order_release);
            atomic_fetch_add_explicit(&p->acquire_fail,1,memory_order_relaxed);
            return 0;
        }
        HfxFrameBlock *b=&hfx_fp_blocks(p)[index];unsigned expected=HFX_FP_FREE;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&expected,HFX_FP_WRITING,
                                                    memory_order_acq_rel,memory_order_acquire)){
            hfx_fp_release_capacity(p,index);
            atomic_fetch_add_explicit(&p->acquire_fail,1,memory_order_relaxed);
            return 0;
        }
        uint64_t old=atomic_load_explicit(&b->generation,memory_order_relaxed);
        if(old>=HFX_FP_MAX_GENERATION){
            atomic_store_explicit(&b->state,HFX_FP_RETIRED,memory_order_release);
            atomic_fetch_add_explicit(&p->retired_blocks,1,memory_order_relaxed);
            continue;
        }
        uint64_t gen=old+1;
        memcpy(b->bytes,frame,len);b->length=len;
        atomic_store_explicit(&b->generation,gen,memory_order_relaxed);
        atomic_store_explicit(&b->lease,(gen<<28)|UINT64_C(1),memory_order_relaxed);
        atomic_store_explicit(&b->state,HFX_FP_READY,memory_order_release);
        atomic_fetch_add(&p->stored,1);
        uint64_t current=atomic_fetch_add(&p->live_blocks,1)+1;hfx_fp_peak(p,current);
        return hfx_fp_pack(gen,index,0);
    }
}
static bool hfx_fp_hold(HfxFramePool *p,uint64_t token){
    uint32_t ix,off;uint64_t gen;
    if(!hfx_fp_unpack(p,token,&ix,&off,&gen))return false;
    HfxFrameBlock *b=&hfx_fp_blocks(p)[ix];
    if(atomic_load_explicit(&b->state,memory_order_acquire)!=HFX_FP_READY)return false;
    uint64_t lease=atomic_load_explicit(&b->lease,memory_order_acquire);
    for(;;){
        uint64_t refs=lease&HFX_FP_REF_MASK;
        if((lease>>28)!=gen || refs==0 || refs==HFX_FP_REF_MASK)return false;
        if(atomic_compare_exchange_weak_explicit(&b->lease,&lease,lease+1u,
                                                 memory_order_acq_rel,memory_order_acquire)){
            atomic_fetch_add_explicit(&p->holds,1,memory_order_relaxed);
            return true;
        }
    }
}
static bool hfx_fp_drop(HfxFramePool *p,uint64_t token){
    uint32_t ix,off;uint64_t gen;
    if(!hfx_fp_unpack(p,token,&ix,&off,&gen))return false;
    HfxFrameBlock *b=&hfx_fp_blocks(p)[ix];
    uint64_t lease=atomic_load_explicit(&b->lease,memory_order_acquire);
    for(;;){
        uint64_t refs=lease&HFX_FP_REF_MASK;
        if((lease>>28)!=gen || refs==0)return false;
        if(atomic_compare_exchange_weak_explicit(&b->lease,&lease,lease-1u,
                                                 memory_order_acq_rel,memory_order_acquire)){
            if(refs==1u){
                atomic_fetch_sub_explicit(&p->live_blocks,1,memory_order_relaxed);
                atomic_store_explicit(&b->state,HFX_FP_FREE,memory_order_release);
                hfx_fp_release_capacity(p,ix);
            }
            return true;
        }
    }
}
static ssize_t hfx_fp_read(HfxFramePool *p,void *dst,size_t n,uint64_t offset){
    uint32_t ix,at;uint64_t gen;
    if(!hfx_fp_unpack(p,offset,&ix,&at,&gen)||n>HFX_FP_FRAME_BYTES-at){if(p)atomic_fetch_add(&p->read_fail,1);errno=EIO;return -1;}
    HfxFrameBlock *b=&hfx_fp_blocks(p)[ix];
    uint64_t lease=atomic_load_explicit(&b->lease,memory_order_acquire);
    if(atomic_load_explicit(&b->state,memory_order_acquire)!=HFX_FP_READY||
       (lease>>28)!=gen || !(lease&HFX_FP_REF_MASK) ||
       at>b->length||n>b->length-at){atomic_fetch_add(&p->read_fail,1);errno=EIO;return -1;}
    memcpy(dst,b->bytes+at,n);return (ssize_t)n;
}
static ssize_t hfx_ref_pread(int fd,void *buf,size_t n,off_t offset){
    if(fd==HFX_FP_VFD){if(offset<0){errno=EIO;return -1;}return hfx_fp_read(hfx_fp_active,buf,n,(uint64_t)offset);}
    return pread(fd,buf,n,offset);
}
static inline bool hfx_ref_hold(int fd,uint64_t token){return fd!=HFX_FP_VFD || hfx_fp_hold(hfx_fp_active,token);}
static inline void hfx_ref_drop(int fd,uint64_t token){if(fd==HFX_FP_VFD)(void)hfx_fp_drop(hfx_fp_active,token);}
#endif
