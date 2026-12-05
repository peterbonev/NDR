#ifndef HFX_NDR_ARENA_REF_H
#define HFX_NDR_ARENA_REF_H
/* Native C11 volatile slab directory entry. Allocation and validation are
 * cold operations. No process address occurs in either reference value.
 * Generations are checked by the owning recyclable pool, not this resolver.
 * Persistent IDs preserve the existing 128-bit journal slab identity;
 * this declaration is not a disk serialization or a persistence engine. */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
typedef struct { uint64_t slab_id,offset,generation; } HfxArenaRef;
typedef struct { uint8_t slab_id[16]; uint64_t offset; } HfxPersistentRef;
typedef struct { unsigned char *base; size_t bytes; uint64_t slab_id; } HfxArena;
/* Reserve offset zero as null. Explicit alignment and overflow checks. */
static inline bool hfx_arena_place(size_t *end,size_t count,size_t width,size_t alignment,size_t *off){
    if(!end||!off||!count||!width||!alignment||(alignment&(alignment-1))||alignment>_Alignof(max_align_t)||*end>SIZE_MAX-(alignment-1))return false;
    size_t start=(*end+alignment-1)&~(alignment-1);
    if(!start||count>(SIZE_MAX-start)/width)return false;
    *off=start;*end=start+count*width;return true;
}
static inline bool hfx_arena_init(HfxArena*a,uint64_t id,size_t bytes){
    if(!a||a->base||!id||!bytes)return false;
    unsigned char *p=calloc(1,bytes);if(!p)return false;
    *a=(HfxArena){p,bytes,id};return true;
}
static inline void hfx_arena_end(HfxArena*a){if(a){free(a->base);*a=(HfxArena){0};}}
static inline bool hfx_arena_range(const HfxArena*a,size_t off,size_t bytes,size_t alignment){
    return a&&a->base&&a->slab_id&&off&&bytes&&alignment&&!(alignment&(alignment-1))&&alignment<=_Alignof(max_align_t)&&!(off&(alignment-1))&&off<=a->bytes&&bytes<=a->bytes-off;
}
/* Caller has a valid lease (for recyclable objects) and expected generation. */
static inline void *hfx_arena_resolve(const HfxArena*a,HfxArenaRef ref,uint64_t generation,size_t bytes,size_t alignment){
    if(!a||!generation||ref.slab_id!=a->slab_id||ref.generation!=generation||ref.offset>SIZE_MAX||!hfx_arena_range(a,(size_t)ref.offset,bytes,alignment))return NULL;
    return a->base+(size_t)ref.offset;
}
#endif
