#ifndef NDR_LEDGER_BRIDGE_H
#define NDR_LEDGER_BRIDGE_H
/* U.32 experimental cold path. Stable bridge address, exclusive serialized
 * owner; catalog, source directory and registry outlive bridge. */
#include "ndr_provenance.h"
#include "hr_ndr_ledger.h"
typedef struct {NbContext context;const Np *provenance;HRNdrLedger *ledger;uint8_t namespace_id[16];} Nlb;
static inline bool nlb_bound(const Nlb*b){
    if(!b||!b->provenance||!ra_ready(b->context.source))return false;
    const Np*a=b->provenance;const NbContext*c=&b->context;
    struct stat ds;
    return !a->hold&&a->catalog==c->catalog&&a->count==c->count&&
        !memcmp(a->ns,b->namespace_id,16)&&!memcmp(a->ns,c->source->registry->ns,16)&&
        a->device==c->source->registry->device&&a->directory==c->source->registry->directory&&
        !fstat(c->dir,&ds)&&S_ISDIR(ds.st_mode)&&ds.st_dev==a->device&&ds.st_ino==a->directory;
}
static inline HRStatus nlb_verify(void*ctx,const HRNdrLocator*l){
    Nlb*b=ctx;return nlb_bound(b)?nb_verify(&b->context,l):HR_ERR_INVALID;
}
/* Non-NULL provision only on initial create. Reopen needs no native geometry,
 * seed, count, or capacity. Namespace is independently taken from U.30/U.27. */
static inline bool nlb_open(Nlb*b,const Np*a,Ra*source,int dir,uint8_t*scratch,size_t cap,int native_dir,const HRNdrProvision*provision){
    if(!b)return false;
    *b=(Nlb){0};
    if(!a||!a->catalog||!a->count||!scratch||!cap)return false;
    b->context=(NbContext){source,dir,a->catalog,a->count,scratch,cap};b->provenance=a;memcpy(b->namespace_id,a->ns,16);
    if(!nlb_bound(b))goto bad;
    for(size_t i=0;i<a->count;i++){const EtPrepare*p=a->catalog[i].p;if(!p||nb_find(&b->context,p->run,p->tx)!=&a->catalog[i])goto bad;}
    b->ledger=hr_ndr_ledger_open_bound(native_dir,provision,b->namespace_id,nlb_verify,b);
    if(!b->ledger)goto bad;
    return true;
bad:*b=(Nlb){0};return false;
}
static inline void nlb_close(Nlb*b){if(b){hr_ndr_ledger_close(b->ledger);*b=(Nlb){0};}}
static inline NbResult nlb_absorb(Nlb*b,uint32_t root,const uint8_t run[16],uint64_t tx,HRNodeRef*out){
    if(!out)return NB_REFUSED;
    *out=(HRNodeRef){0};
    if(!b||!b->ledger||!run||!nlb_bound(b))return NB_REFUSED;
    NbContext*c=&b->context;const NbEvidence*e=nb_find(c,run,tx);if(!e)return NB_REFUSED;
    uint64_t count;if(hr_ndr_ledger_count(b->ledger,&count)!=HR_OK)return NB_NATIVE_HOLD;
    NaIdentity stage;NaResult q=ra_absorb(c->source,root,c->dir,e->tx,e->p,e->r,e->d,e->n,e->spec,e->ns,e->permit,e->spans,e->nspans,e->total,c->scratch,c->cap,&stage);
    if(q==NA_UNCERTAIN)return NB_STAGE_UNCERTAIN;
    if(q!=NA_CREATED&&q!=NA_DUPLICATE)return NB_REFUSED;
    HRNdrLocator l;AaSource saved;
    if(!nb_resolve(c,run,tx,&l,&saved)||l.source_root!=stage.root||l.source_node!=stage.node)return NB_NATIVE_HOLD;
    HRNodeRef native;int created;
    if(hr_ndr_ledger_attach(b->ledger,&l,&native,&created)!=HR_OK)return NB_NATIVE_HOLD;
    *out=native;return created?NB_CREATED:NB_DUPLICATE;
}
#endif
