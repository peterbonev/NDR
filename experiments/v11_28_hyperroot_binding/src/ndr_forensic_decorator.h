/* Optional forensic ABI decorator. Raw admission before NDR callback.
 * No hashing here: cold sink owns content hashing and durability. */
#ifndef NDR_FORENSIC_DECORATOR_H
#define NDR_FORENSIC_DECORATOR_H
#include "ndr_ingress_abi.h"
#include "ndr_forensic_pool.h"
/* Failure notification MUST be nonblocking, no I/O, no allocation; caller
 * implements independent bounded loss admission and explicit overflow. */
typedef void (*HfxIngressLossFn)(void *,const HfxIngressFrame *,unsigned);
typedef struct {
    HfxIngressAbi base;
    HfxForensicPool *pool;
    HfxIngressLossFn loss;
    void *loss_context;
} HfxForensicDecorator;
static inline HfxForensicMeta hfx_fd_meta(const HfxIngressFrame *f){
    return (HfxForensicMeta){.sequence=f->sequence,.mode_epoch=f->mode_epoch,.original_ns=f->original_ns,
        .receive_utc_ns=f->receive_utc_ns,.receive_mono_ns=f->receive_mono_ns,.source=f->source,
        .interface_id=f->interface_id,.section=f->section,.dlt=f->dlt,.captured_len=f->captured_len,
        .wire_len=f->wire_len,.available_len=f->available_len,.original_present=f->original_present,
        .original_required=f->original_required};
}
/* NDR consumes its own borrowed ingress view, not the forensic copy. Its
 * logical pool role is completed after the synchronous base call. On pool
 * misses NDR receives exactly the same input and result, independent of loss.
 * Base callback may not retain the pointer; engine integration must separately
 * audit any downstream reference ownership. */
static inline bool hfx_fd_ingest(void *ctx,const HfxIngressFrame *f){
    HfxForensicDecorator *d=ctx;
    if(!f)return false;
    HfxForensicMeta m=hfx_fd_meta(f);HfxForensicRef r;HfxForensicLease lease;
    bool stored=hfx_f_publish(d->pool,&m,f->bytes,&r),held=false;
    if(stored){
        held=hfx_f_claim(d->pool,r,HFX_F_NDR,&lease);
        if(!held){hfx_f_loss(d->pool,HFX_F_BAD_INPUT,0);d->loss(d->loss_context,f,HFX_F_BAD_INPUT);}
    }else{
        unsigned flag=(!m.sequence||!m.mode_epoch||m.available_len>d->pool->frame_bytes||
                       (m.available_len&&!f->bytes))?HFX_F_BAD_INPUT:HFX_F_FULL;
        d->loss(d->loss_context,f,flag);
    }
    bool result=d->base.ingest(d->base.context,f);
    if(held&&!hfx_f_finish(d->pool,r,HFX_F_NDR,true)){
        hfx_f_loss(d->pool,HFX_F_BAD_INPUT,0);d->loss(d->loss_context,f,HFX_F_BAD_INPUT);
    }
    return result;
}
static inline bool hfx_fd_init(HfxForensicDecorator *d,const HfxIngressAbi *base,HfxForensicPool *p,
        HfxIngressLossFn loss,void *loss_context,HfxIngressAbi *out){
    if(!d||!out||!hfx_ingress_valid(base)||base->ingest==hfx_fd_ingest||!p||!p->slots||!loss)return false;
    *d=(HfxForensicDecorator){*base,p,loss,loss_context};
    *out=hfx_ingress_abi(hfx_fd_ingest,d);return true;
}
#endif
