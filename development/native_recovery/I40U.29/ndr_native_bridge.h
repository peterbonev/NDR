#ifndef NDR_NATIVE_BRIDGE_H
#define NDR_NATIVE_BRIDGE_H
/* Experimental cold bridge. Trusted immutable provenance catalog and source
 * directory, exclusive serialized Ra owner. Catalog is not yet persisted.
 * Native and staging commits are separate; retry after reconciliation. */
#include "ndr_registry_absorption.h"
#include "hr_ndr_native.h"
typedef struct {
    const char *tx;const EtPrepare *p;const EtRef *r;const NdrEvDescriptor *d;
    size_t n;const EvsSlab *spec;size_t ns;const NdrEvPermit *permit;
    const NdrEvSpan *spans;size_t nspans;uint64_t total;
} NbEvidence;
typedef struct {Ra *source;int dir;const NbEvidence *catalog;size_t count;uint8_t *scratch;size_t cap;} NbContext;
typedef struct {NbContext context;HRNdrNative *native;} Nb;
static inline const NbEvidence *nb_find(const NbContext*c,const uint8_t run[16],uint64_t tx){
    const NbEvidence *found=NULL;
    for(size_t i=0;i<c->count;i++){const NbEvidence *e=&c->catalog[i];if(e->p&&e->p->tx==tx&&!memcmp(e->p->run,run,16)){if(found)return NULL;found=e;}}
    return found;
}
static inline bool nb_resolve(const NbContext*c,const uint8_t run[16],uint64_t tx,HRNdrLocator*out,AaSource*saved){
    *out=(HRNdrLocator){0};if(!ra_ready(c->source))return false;
    NaKey key={.tx=tx};memcpy(key.run,run,16);uint64_t id=ar_find(&c->source->index,&key);Va*v=ra_node(c->source,id);
    if(!id||!v||v->hold||ar_find(&v->index,&key)!=id||!va_lookup(v,id,saved))return false;
    uint8_t h[NA_HEAD];if(!aa_source(saved,0,h,sizeof h)||memcmp(h+8,run,16)||na_get(h+24)!=tx)return false;
    *out=(HRNdrLocator){.tx=tx,.source_root=v->root,.source_node=id,.descriptor_offset=VA_BOOT+VA_SLOT*(id-v->base),.reference_offset=saved->off,.reference_bytes=saved->size,.mode=h[32]};memcpy(out->run,run,16);memcpy(out->pair,v->pair,16);return true;
}
static inline bool nb_same(const HRNdrLocator*a,const HRNdrLocator*b){return !memcmp(a->run,b->run,16)&&!memcmp(a->pair,b->pair,16)&&a->tx==b->tx&&a->source_root==b->source_root&&a->source_node==b->source_node&&a->descriptor_offset==b->descriptor_offset&&a->reference_offset==b->reference_offset&&a->reference_bytes==b->reference_bytes&&a->mode==b->mode;}
/* The callback does actual U.19 verification, not a caller verdict. Bind the
 * verified canonical bytes to the exact committed U.27 source record. */
static inline HRStatus nb_verify(void*ctx,const HRNdrLocator*l){
    NbContext*c=ctx;if(!c||!l)return HR_ERR_NULL;
    const NbEvidence *e=nb_find(c,l->run,l->tx);HRNdrLocator actual;AaSource saved;
    if(!e||!nb_resolve(c,l->run,l->tx,&actual,&saved)||!nb_same(l,&actual))return HR_ERR_INVALID;
    EtReceipt receipt;if(!evs_verify(c->dir,e->tx,e->p,e->r,e->d,e->n,e->spec,e->ns,e->permit,e->spans,e->nspans,e->total,c->scratch,c->cap,&receipt))return HR_ERR_INVALID;
    if(receipt.count!=e->n||receipt.terminal_offset!=ET_HEAD+(uint64_t)e->n*ET_REF||saved.size!=receipt.terminal_offset+ET_TAIL)return HR_ERR_INVALID;
    NvWire w={.refs=e->r,.terminal=receipt.terminal_offset};et_head(w.head,&receipt.prepare,receipt.count);memcpy(w.tail,"NDRCOM01",8);memcpy(w.tail+8,receipt.prepare.run,16);et_put(w.tail+24,receipt.prepare.tx);et_put(w.tail+32,w.terminal);memcpy(w.tail+48,receipt.seal,32);
    uint8_t a[4096],b[4096];for(uint64_t off=0;off<saved.size;){size_t z=saved.size-off>sizeof a?sizeof a:(size_t)(saved.size-off);if(!nv_read(&w,off,a,z)||!aa_source(&saved,off,b,z)||memcmp(a,b,z))return HR_ERR_INVALID;off+=z;}
    return HR_OK;
}
/* Stable object address and catalog lifetime required until close. Fresh Nb
 * only; the fixed verifier is installed on create AND reopen. */
static inline bool nb_open(Nb*b,NbContext c,int native_dir,int create,const HRNodeBackingSpec*sp,HRDescriptorID desc,const HRIdentityAllocator*seed,size_t capacity,uint64_t expected){
    if(!b)return false;
    *b=(Nb){0};if(!ra_ready(c.source)||!c.catalog||!c.count||!c.scratch||!c.cap)return false;
    for(size_t i=0;i<c.count;i++){const EtPrepare*p=c.catalog[i].p;if(!p||nb_find(&c,p->run,p->tx)!=&c.catalog[i])return false;}
    b->context=c;b->native=hr_ndr_native_open(native_dir,create,sp,desc,seed,capacity,expected,nb_verify,&b->context);return b->native!=NULL;
}
static inline void nb_close(Nb*b){if(b){hr_ndr_native_close(b->native);*b=(Nb){0};}}
typedef enum {NB_REFUSED,NB_STAGE_UNCERTAIN,NB_NATIVE_HOLD,NB_CREATED,NB_DUPLICATE} NbResult;
/* No native ID exposed unless both commits succeeded (or exact replay).
 * Durable staging is intentionally retained when native publication fails. */
static inline NbResult nb_absorb(Nb*b,uint32_t root,const uint8_t run[16],uint64_t tx,HRNodeRef*out){
    if(!out)return NB_REFUSED;
    *out=(HRNodeRef){0};if(!b||!b->native||!run)return NB_REFUSED;
    NbContext*c=&b->context;const NbEvidence*e=nb_find(c,run,tx);if(!e)return NB_REFUSED;
    NaIdentity stage;NaResult q=ra_absorb(c->source,root,c->dir,e->tx,e->p,e->r,e->d,e->n,e->spec,e->ns,e->permit,e->spans,e->nspans,e->total,c->scratch,c->cap,&stage);
    if(q==NA_UNCERTAIN)return NB_STAGE_UNCERTAIN;
    if(q!=NA_CREATED&&q!=NA_DUPLICATE)return NB_REFUSED;
    HRNdrLocator l;AaSource saved;if(!nb_resolve(c,run,tx,&l,&saved)||l.source_root!=stage.root||l.source_node!=stage.node)return NB_NATIVE_HOLD;
    HRNodeRef native;int created;if(hr_ndr_native_attach(b->native,&l,&native,&created)!=HR_OK)return NB_NATIVE_HOLD;
    *out=native;return created?NB_CREATED:NB_DUPLICATE;
}
#endif
