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

#define HFX_FP_FRAME_BYTES 65536u
#define HFX_FP_MAX_GENERATION UINT64_C(0x7ffffffff)
#define HFX_FP_VFD (-2)
#define HFX_FP_FREE 0u
#define HFX_FP_WRITING 1u
#define HFX_FP_READY 2u

typedef struct {
    atomic_uint state;
    atomic_uint refs;
    atomic_uint_fast64_t generation;
    uint32_t length;
    unsigned char bytes[HFX_FP_FRAME_BYTES];
} HfxFrameBlock;
typedef struct {
    HfxFrameBlock *blocks;
    uint32_t capacity;
    atomic_uint_fast64_t cursor,stored,acquire_fail,oversized,read_fail,holds,live_blocks,peak_blocks;
} HfxFramePool;
static _Thread_local HfxFramePool *hfx_fp_active;
static bool hfx_fp_init(HfxFramePool *pool,uint32_t capacity){
    if(!pool||capacity==0||capacity>4096)return false;
    memset(pool,0,sizeof *pool);
    pool->blocks=calloc(capacity,sizeof *pool->blocks);
    if(!pool->blocks)return false;
    pool->capacity=capacity;
    return atomic_is_lock_free(&pool->blocks[0].state)&&
           atomic_is_lock_free(&pool->blocks[0].refs)&&
           atomic_is_lock_free(&pool->blocks[0].generation);
}
static void hfx_fp_destroy(HfxFramePool *pool){if(!pool)return;free(pool->blocks);pool->blocks=NULL;pool->capacity=0;}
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
static uint64_t hfx_fp_store(HfxFramePool *p,const void *frame,uint32_t len){
    if(!p||!p->blocks||!frame||!len)return 0;
    if(len>HFX_FP_FRAME_BYTES){atomic_fetch_add(&p->oversized,1);return 0;}
    for(uint32_t n=0;n<p->capacity;n++){
        uint32_t ix=(uint32_t)(atomic_fetch_add_explicit(&p->cursor,1,memory_order_relaxed)%p->capacity);
        HfxFrameBlock *b=&p->blocks[ix];unsigned expected=HFX_FP_FREE;
        if(!atomic_compare_exchange_strong_explicit(&b->state,&expected,HFX_FP_WRITING,memory_order_acq_rel,memory_order_relaxed))continue;
        uint64_t old=atomic_load_explicit(&b->generation,memory_order_relaxed);
        if(old>=HFX_FP_MAX_GENERATION){
            /* Never wrap a generation. Permanently exhaust this block. */
            continue;
        }
        uint64_t gen=old+1;
        memcpy(b->bytes,frame,len);b->length=len;
        atomic_store_explicit(&b->generation,gen,memory_order_relaxed);
        atomic_store_explicit(&b->refs,1,memory_order_relaxed);
        atomic_store_explicit(&b->state,HFX_FP_READY,memory_order_release);
        atomic_fetch_add(&p->stored,1);
        uint64_t current=atomic_fetch_add(&p->live_blocks,1)+1;hfx_fp_peak(p,current);
        return hfx_fp_pack(gen,ix,0);
    }
    atomic_fetch_add(&p->acquire_fail,1);return 0;
}
static bool hfx_fp_hold(HfxFramePool *p,uint64_t token){
    uint32_t ix,off;uint64_t gen;
    if(!hfx_fp_unpack(p,token,&ix,&off,&gen))return false;
    HfxFrameBlock *b=&p->blocks[ix];
    if(atomic_load_explicit(&b->state,memory_order_acquire)!=HFX_FP_READY||
       atomic_load_explicit(&b->generation,memory_order_acquire)!=gen)return false;
    unsigned refs=atomic_load_explicit(&b->refs,memory_order_acquire);
    while(refs && refs<UINT32_MAX){
        if(atomic_compare_exchange_weak_explicit(&b->refs,&refs,refs+1,memory_order_acq_rel,memory_order_acquire)){
            atomic_fetch_add(&p->holds,1);return true;
        }
    }
    return false;
}
static bool hfx_fp_drop(HfxFramePool *p,uint64_t token){
    uint32_t ix,off;uint64_t gen;
    if(!hfx_fp_unpack(p,token,&ix,&off,&gen))return false;
    HfxFrameBlock *b=&p->blocks[ix];
    if(atomic_load_explicit(&b->state,memory_order_acquire)!=HFX_FP_READY||
       atomic_load_explicit(&b->generation,memory_order_acquire)!=gen)return false;
    unsigned refs=atomic_load_explicit(&b->refs,memory_order_acquire);
    while(refs){
        if(atomic_compare_exchange_weak_explicit(&b->refs,&refs,refs-1,memory_order_acq_rel,memory_order_acquire)){
            if(refs==1){atomic_fetch_sub(&p->live_blocks,1);atomic_store_explicit(&b->state,HFX_FP_FREE,memory_order_release);}
            return true;
        }
    }
    return false;
}
static ssize_t hfx_fp_read(HfxFramePool *p,void *dst,size_t n,uint64_t offset){
    uint32_t ix,at;uint64_t gen;
    if(!hfx_fp_unpack(p,offset,&ix,&at,&gen)||n>HFX_FP_FRAME_BYTES-at){if(p)atomic_fetch_add(&p->read_fail,1);errno=EIO;return -1;}
    HfxFrameBlock *b=&p->blocks[ix];
    if(atomic_load_explicit(&b->state,memory_order_acquire)!=HFX_FP_READY||
       atomic_load_explicit(&b->generation,memory_order_acquire)!=gen||
       !atomic_load_explicit(&b->refs,memory_order_acquire)||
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
