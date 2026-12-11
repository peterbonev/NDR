#ifndef HFX_NDR_SLAB_DIRECTORY_H
#define HFX_NDR_SLAB_DIRECTORY_H
/* Run-scoped, bounded C11 directory. One cold writer; sealed lookup is read
 * only. Unseal, rebind, retire and destroy require all users quiescent.
 * Namespace must be unique for each directory lifetime (engine run nonce).
 * Directory does not own allocations or grant a lease on recyclable records. */
#include "ndr_arena_ref.h"
#include <string.h>
#define HFX_SD_CAP 64u
#define HFX_SD_REGIONS 48u
#define HFX_SD_SHARED UINT32_MAX
typedef enum {
    HFX_SD_HISTORY_LANES=1,HFX_SD_HOST_SCOPE,HFX_SD_HOST_BUCKET,HFX_SD_HOST_REG,
    HFX_SD_SERVICE_SCOPE,HFX_SD_SERVICE_BUCKET,HFX_SD_HISTORY_SCRATCH,
    HFX_SD_TCP_SESSION,HFX_SD_FLOW,HFX_SD_HANDSHAKE,HFX_SD_HTTP_EVENT,
    HFX_SD_FRAGMENT,HFX_SD_DNS,
    HFX_SD_PACKET_SLOT,HFX_SD_FRAME_BLOCK,HFX_SD_WHEEL_BUCKET,
    HFX_SD_FALLBACK_WORD,HFX_SD_WHEEL_WORD,HFX_SD_WHEEL_SUMMARY,
    HFX_SD_AUTH_ROOT,HFX_SD_AUTH_NODE,HFX_SD_EPISODE_RECORD,
    HFX_SD_RET_BUCKET,HFX_SD_RET_RECORD,HFX_SD_RET_BYTES
} HfxSlabKind;
typedef struct {size_t offset,count,width,alignment;uint32_t kind,owner;} HfxSlabRegion;
typedef struct {HfxArena arena;unsigned count;bool live;HfxSlabRegion region[HFX_SD_REGIONS];} HfxSlabEntry;
typedef struct {uint8_t namespace_id[16];unsigned issued;bool initialized,sealed;HfxSlabEntry entry[HFX_SD_CAP];} HfxSlabDirectory;
typedef struct {uint8_t namespace_id[16];HfxArenaRef address;uint32_t region;} HfxSlabRef;
static inline bool hfx_sd_init(HfxSlabDirectory *d,const uint8_t ns[16]){
    if(!d||!ns||d->initialized)return false;
    unsigned any=0;for(unsigned i=0;i<16;i++)any|=ns[i];if(!any)return false;
    memset(d,0,sizeof *d);memcpy(d->namespace_id,ns,16);d->initialized=true;return true;
}
static inline bool hfx_sd_disjoint(const HfxSlabDirectory*d,const HfxArena*a,uint64_t except){
    if(!a||!a->base||!a->bytes)return false;
    uintptr_t begin=(uintptr_t)a->base;
    if(begin%_Alignof(max_align_t)||a->bytes>UINTPTR_MAX-begin)return false;
    uintptr_t end=begin+a->bytes;
    for(unsigned i=0;i<d->issued;i++)if(d->entry[i].live&&i+1!=except){
        const HfxArena*b=&d->entry[i].arena;uintptr_t x=(uintptr_t)b->base;
        if(begin<x+b->bytes&&x<end)return false;
    }
    return true;
}
static inline bool hfx_sd_regions(const HfxArena*a,const HfxSlabRegion*r,unsigned n){
    if(!r||!n||n>HFX_SD_REGIONS)return false;
    size_t end=0;
    for(unsigned i=0;i<n;i++){
        const HfxSlabRegion*v=&r[i];
        if(v->kind<HFX_SD_HISTORY_LANES||v->kind>HFX_SD_RET_BYTES||!v->width||!v->count||!v->alignment||v->width%v->alignment||v->count>SIZE_MAX/v->width)return false;
        size_t bytes=v->count*v->width;
        if(v->offset<end||!hfx_arena_range(a,v->offset,bytes,v->alignment))return false;
        end=v->offset+bytes;
    }
    return true;
}
/* Registration transfers no ownership. IDs are monotonically issued and never
 * reused, even after retirement. Caller keeps arena alive until retire. */
static inline bool hfx_sd_register(HfxSlabDirectory*d,HfxArena*a,const HfxSlabRegion*r,unsigned n){
    if(!d||!d->initialized||d->sealed||d->issued>=HFX_SD_CAP||!hfx_sd_disjoint(d,a,0)||!hfx_sd_regions(a,r,n))return false;
    unsigned i=d->issued;HfxSlabEntry*e=&d->entry[i];
    e->arena=*a;e->arena.slab_id=i+1;e->count=n;memcpy(e->region,r,n*sizeof *r);e->live=true;
    a->slab_id=i+1;d->issued++;return true;
}
static inline bool hfx_sd_seal(HfxSlabDirectory*d){if(!d||!d->initialized||d->sealed)return false;d->sealed=true;return true;}
/* Only call after every resolver and borrowed view has stopped. */
static inline bool hfx_sd_unseal(HfxSlabDirectory*d){if(!d||!d->initialized||!d->sealed)return false;d->sealed=false;return true;}
static inline HfxSlabEntry*hfx_sd_mut(HfxSlabDirectory*d,uint64_t id){
    return d&&d->initialized&&!d->sealed&&id&&id<=d->issued&&d->entry[id-1].live?&d->entry[id-1]:NULL;
}
static inline bool hfx_sd_rebind(HfxSlabDirectory*d,const HfxArena*a){
    HfxSlabEntry*e=a?hfx_sd_mut(d,a->slab_id):NULL;
    if(!e||a->bytes!=e->arena.bytes||!hfx_sd_disjoint(d,a,a->slab_id)||!hfx_sd_regions(a,e->region,e->count))return false;
    e->arena=*a;return true;
}
static inline bool hfx_sd_retire(HfxSlabDirectory*d,const HfxArena*a){
    HfxSlabEntry*e=a?hfx_sd_mut(d,a->slab_id):NULL;
    if(!e||a->base!=e->arena.base||a->bytes!=e->arena.bytes)return false;
    e->live=false;e->arena=(HfxArena){0};return true;
}
static inline const HfxSlabEntry*hfx_sd_get(const HfxSlabDirectory*d,uint64_t id){
    return d&&d->initialized&&d->sealed&&id&&id<=d->issued&&d->entry[id-1].live?&d->entry[id-1]:NULL;
}
static inline bool hfx_sd_issue(const HfxSlabDirectory*d,uint64_t id,unsigned region,size_t index,uint64_t generation,HfxSlabRef*out){
    if(!out)return false;
    *out=(HfxSlabRef){0};const HfxSlabEntry*e=hfx_sd_get(d,id);
    if(!e||region>=e->count||!generation)return false;
    const HfxSlabRegion*r=&e->region[region];if(index>=r->count)return false;
    memcpy(out->namespace_id,d->namespace_id,16);out->region=region;
    out->address=(HfxArenaRef){id,r->offset+index*r->width,generation};return true;
}
/* Expected generation must be independently validated by the owning pool.
 * The directory validates typed whole-record addresses, not packet leases. */
static inline void*hfx_sd_resolve(const HfxSlabDirectory*d,HfxSlabRef ref,uint32_t kind,uint32_t owner,uint64_t generation,size_t width){
    const HfxSlabEntry*e=hfx_sd_get(d,ref.address.slab_id);
    if(!e||memcmp(ref.namespace_id,d->namespace_id,16)||ref.region>=e->count)return NULL;
    const HfxSlabRegion*r=&e->region[ref.region];
    if(r->kind!=kind||r->owner!=owner||r->width!=width||ref.address.offset<r->offset||ref.address.offset>SIZE_MAX)return NULL;
    size_t delta=(size_t)ref.address.offset-r->offset;
    if(delta%r->width||delta/r->width>=r->count)return NULL;
    return hfx_arena_resolve(&e->arena,ref.address,generation,width,r->alignment);
}
#endif
