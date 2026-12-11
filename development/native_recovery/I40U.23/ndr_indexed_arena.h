#ifndef NDR_INDEXED_ARENA_H
#define NDR_INDEXED_ARENA_H
#include "ndr_absorb_arena.h"
#include "ndr_absorb_radix.h"
typedef struct {Aa *arena;Ar index;} Ai;
/* Owner-only operations. RAM index is disposable, rebuilt from committed slots. */
static inline bool ai_build(Ai*i,Aa*a){
    if(!i||!a||a->hold||a->limit>UINT32_MAX/2u)return false;
    i->arena=a;if(!ar_init(&i->index,(uint32_t)(2*a->limit-1)))return false;
    for(uint64_t j=0;j<a->slots;j++){AaSource s;uint8_t h[NA_HEAD];int z=aa_slot(a,j,&s);if(z<0)goto bad;if(!z)continue;
        if(!aa_source(&s,0,h,sizeof h))goto bad;
        NaKey k={.tx=na_get(h+24)};memcpy(k.run,h+8,16);
        if(ar_insert(&i->index,&k,a->base+j)!=1)goto bad;
    }return true;
bad:ar_close(&i->index);a->hold=true;return false;
}
static inline void ai_close(Ai*i){ar_close(&i->index);}
static inline NaResult ai_publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};Ai*i=v;if(!i||!i->index.pool||!k||!read)return NA_HOLD;
    Aa*a=i->arena;if(a->hold||n<AA_MIN||n>a->cap)return NA_HOLD;
    uint8_t b[4096],c[4096];uint64_t id=ar_find(&i->index,k);
    if(id){AaSource s;if(!aa_lookup(a,id,&s)){a->hold=true;return NA_HOLD;}if(s.size!=n)return NA_CONFLICT;
        for(uint64_t off=0;off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);if(!read(src,off,b,q)||!aa_source(&s,off,c,q))return NA_HOLD;if(memcmp(b,c,q))return NA_CONFLICT;off+=q;}
        *out=(NaIdentity){a->root,id};return NA_DUPLICATE;}
    if(a->slots==a->limit||i->index.cap-i->index.used<(i->index.used?2u:1u))return NA_HOLD;
    id=a->base+a->slots;uint8_t h[AA_HDR]={0};memcpy(h,"NDRSLOT1",8);aa_put(h+8,id);aa_put(h+16,n);aa_put(h+24,a->root);
    bool ok=aa_write(a->fd,h,sizeof h);for(uint64_t off=0;ok&&off<n;){size_t q=n-off>sizeof b?sizeof b:(size_t)(n-off);ok=read(src,off,b,q)&&aa_write(a->fd,b,q);off+=q;}
    if(!ok||!aa_zero(a->fd,a->cap-n)||!aa_sync(a->fd)||!aa_write(a->fd,aa_commit,AA_END)||!aa_sync(a->fd)){a->hold=true;return NA_UNCERTAIN;}
    a->slots++;if(ar_insert(&i->index,k,id)!=1){a->hold=true;return NA_UNCERTAIN;}
    *out=(NaIdentity){a->root,id};return NA_CREATED;
}
#endif
