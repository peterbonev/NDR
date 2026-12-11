#ifndef NDR_REGISTRY_ABSORPTION_H
#define NDR_REGISTRY_ABSORPTION_H
/* Experimental registry-wide owner. All committed grants must be provisioned.
 * Do not reserve grants, use direct arena APIs, or access this owner concurrently.
 * This is not HyperROOT general-forest attachment. */
#include "ndr_identity_registry.h"
#include "ndr_verified_absorption.h"
typedef struct {Ir *registry;Va *arenas;uint64_t count;Ar index;bool hold;} Ra;
static inline void ra_close(Ra*a){
    if(!a)return;
    if(a->arenas){for(uint64_t j=0;j<a->count;j++)if(a->arenas[j].d>=0)(void)va_close(&a->arenas[j]);free(a->arenas);}
    if(a->index.pool)ar_close(&a->index);
    *a=(Ra){.hold=true};
}
static inline bool ra_open(Ra*a,Ir*r,int dir){
    if(!a)return false;
    *a=(Ra){.hold=true};if(!r||r->hold||!r->slots||r->slots>SIZE_MAX/sizeof(Va)||r->slots>(UINT32_MAX/2u)/r->extent)return false;
    a->registry=r;a->count=r->slots;a->arenas=calloc((size_t)a->count,sizeof(Va));if(!a->arenas)return false;
    for(uint64_t j=0;j<a->count;j++)a->arenas[j].d=a->arenas[j].r=-1;
    if(!ar_init(&a->index,(uint32_t)(2*a->count*r->extent-1)))goto bad;
    for(uint64_t j=0;j<a->count;j++){
        IrGrant g;int z=ir_slot(r,j,&g);if(z<0)goto bad;if(!z)continue;
        Va*v=&a->arenas[j];if(!ir_open_arena(r,v,dir,&g,false))goto bad;
        for(uint64_t k=0;k<v->slots;k++){
            AaSource s;NaKey key;z=va_slot(v,k,&s,&key);if(z<0)goto bad;if(!z)continue;
            if(ar_insert(&a->index,&key,v->base+k)!=1)goto bad;
        }
    }
    a->hold=false;return true;
bad:ra_close(a);return false;
}
static inline bool ra_ready(const Ra*a){return a&&!a->hold&&a->registry&&!a->registry->hold&&a->count==a->registry->slots;}
static inline Va*ra_root(Ra*a,uint32_t root){if(!ra_ready(a)||root<a->registry->first_root)return NULL;uint64_t i=(uint64_t)root-a->registry->first_root;return i<a->count&&a->arenas[i].d>=0?&a->arenas[i]:NULL;}
static inline Va*ra_node(Ra*a,uint64_t id){if(!ra_ready(a)||id<a->registry->first_node)return NULL;uint64_t i=(id-a->registry->first_node)/a->registry->extent;return i<a->count&&a->arenas[i].d>=0?&a->arenas[i]:NULL;}
typedef struct {Ra *owner;uint32_t root;} RaTarget;
static inline NaResult ra_publish(void*v,const NaKey*k,uint64_t n,NaRead read,void*src,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};RaTarget*t=v;if(!t||!ra_ready(t->owner)||!k||!read)return NA_HOLD;
    Ra*a=t->owner;Va*target=ra_root(a,t->root);if(!target)return NA_HOLD;
    uint64_t id=ar_find(&a->index,k);
    if(id){Va*old=ra_node(a,id);if(!old){a->hold=true;return NA_HOLD;}
        AaSource saved;if(ar_find(&old->index,k)!=id||!va_lookup(old,id,&saved)){a->hold=true;return NA_HOLD;}
        if(saved.size!=n)return NA_CONFLICT;
        uint8_t x[4096],y[4096];for(uint64_t off=0;off<n;){size_t z=n-off>sizeof x?sizeof x:(size_t)(n-off);if(!read(src,off,x,z)||!aa_source(&saved,off,y,z))return NA_HOLD;if(memcmp(x,y,z))return NA_CONFLICT;off+=z;}
        *out=(NaIdentity){old->root,id};return NA_DUPLICATE;}
    NaIdentity made={0};NaResult q=va_publish(target,k,n,read,src,&made);
    if(q==NA_CREATED){if(ar_insert(&a->index,k,made.node)!=1){a->hold=true;return NA_UNCERTAIN;}*out=made;return q;}
    if(q!=NA_HOLD||target->hold){a->hold=true;return NA_UNCERTAIN;}return NA_HOLD;
}
/* Verify before every publication and replay, using identical U.25 encoding. */
static inline NaResult ra_absorb(Ra*a,uint32_t root,int dir,const char*tx,const EtPrepare*p,const EtRef*r,const NdrEvDescriptor*d,size_t n,const EvsSlab*spec,size_t ns,const NdrEvPermit*permit,const NdrEvSpan*spans,size_t nspans,uint64_t total,uint8_t*scratch,size_t cap,NaIdentity*out){
    if(!out)return NA_HOLD;
    *out=(NaIdentity){0};if(!ra_root(a,root))return NA_HOLD;
    EtReceipt receipt;if(!evs_verify(dir,tx,p,r,d,n,spec,ns,permit,spans,nspans,total,scratch,cap,&receipt))return NA_HOLD;
    if(receipt.count!=n||receipt.terminal_offset!=ET_HEAD+(uint64_t)n*ET_REF)return NA_HOLD;
    NvWire w={.refs=r,.terminal=receipt.terminal_offset};et_head(w.head,&receipt.prepare,receipt.count);memcpy(w.tail,"NDRCOM01",8);memcpy(w.tail+8,receipt.prepare.run,16);et_put(w.tail+24,receipt.prepare.tx);et_put(w.tail+32,w.terminal);memcpy(w.tail+48,receipt.seal,32);
    RaTarget target={a,root};return na_submit_verified(nv_read,&w,w.terminal+ET_TAIL,ra_publish,&target,out);
}
#endif
