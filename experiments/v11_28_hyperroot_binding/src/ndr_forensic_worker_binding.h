/* V11.30B.3b: bind the readiness worker to existing batch and decorator.
 * Does not establish capture readiness or select a mode. The engine must
 * enable full-frame acquisition upstream before selecting forensic ABI.
 * The caller owns fresh pool and sinks; all ingress callers must join
 * before stop. The binding object is stable until stop+destroy. */
#ifndef NDR_FORENSIC_WORKER_BINDING_H
#define NDR_FORENSIC_WORKER_BINDING_H
#include "ndr_forensic_worker.h"
#include "ndr_forensic_batch.h"
#include "ndr_forensic_decorator.h"

typedef struct {
    HfxForensicWorker worker;
    HfxForensicBatch batch;
    HfxForensicDecorator decorator;
    HfxIngressAbi decorated;
} HfxFwBinding;
static inline bool hfx_fwb_drain(void *ctx){
    HfxFwBinding *b=ctx;return hfx_fb_drain(&b->batch).claimed!=0;
}
static inline bool hfx_fwb_persist(void *ctx,const HfxFwLoss *l){
    HfxFwBinding *b=ctx;
    HfxFsLoss loss={.first_sequence=l->first_sequence,.last_sequence=l->last_sequence,
        .mode_epoch=l->mode_epoch,.count=l->count,.lost_bytes=l->lost_bytes,
        .source=l->source,.interface_id=l->interface_id,.section=l->section,.flags=l->flags,
        .sequence_known=l->sequence_known,.bytes_known=l->bytes_known};
    return hfx_fb_note_loss(&b->batch,&loss);
}
static inline bool hfx_fwb_end(void *ctx){
    HfxFwBinding *b=ctx;HfxForensicWorker *w=&b->worker;
    /* Do not fabricate an epoch or source for overflowed loss records.
     * These sticky run-level counts are not yet a durable overflow journal. */
    if(atomic_load(&w->losses.overflow))hfx_f_loss(b->batch.pool,HFX_F_FULL,0);
    if(atomic_load(&w->losses.invalid)||atomic_load(&w->notify_errors))hfx_f_loss(b->batch.pool,HFX_F_BAD_INPUT,0);
    return hfx_fb_end(&b->batch);
}
static inline void hfx_fwb_loss(void *ctx,const HfxIngressFrame *f,unsigned flag){
    HfxFwBinding *b=ctx;
    HfxFwLoss loss={.first_sequence=f->sequence,.last_sequence=f->sequence,
        .mode_epoch=f->mode_epoch,.count=1,.lost_bytes=flag==HFX_F_FULL?f->available_len:0,
        .source=f->source,.interface_id=f->interface_id,.section=f->section,.flags=flag,
        .sequence_known=f->sequence!=0,.bytes_known=flag==HFX_F_FULL};
    /* A BAD_INPUT callback may be an internal ownership failure, not a
     * confirmed loss of bytes. Unknown byte count is deliberate. */
    /* Keep the decorator loss hook memory-only. The wrapper notifies once
     * after the synchronous base call, for both successful and failed admission. */
    (void)hfx_fw_loss_put(&b->worker.losses,&loss);
}
static inline bool hfx_fwb_ingest(void *ctx,const HfxIngressFrame *f){
    HfxFwBinding *b=ctx;bool result=b->decorated.ingest(b->decorated.context,f);
    /* Notify after the synchronous base callback and its logical NDR release.
     * One coalesced readiness notification covers raw and loss publication. */
    (void)hfx_fw_notify(&b->worker);return result;
}
static inline bool hfx_fwb_start(HfxFwBinding *b,const HfxIngressAbi *base,
        HfxForensicPool *p,HfxFsSink *primary,HfxFsSink *failure,uint32_t batch_limit,
        uint32_t loss_capacity,uint32_t loss_probes,HfxIngressAbi *out){
    if(!out)return false;
    HfxIngressAbi saved=base?*base:(HfxIngressAbi){0};*out=(HfxIngressAbi){0};
    if(!b||!hfx_ingress_valid(&saved)||saved.ingest==hfx_fwb_ingest)return false;
    memset(b,0,sizeof *b);
    if(!hfx_fb_init(&b->batch,p,primary,failure,batch_limit)||
       !hfx_fd_init(&b->decorator,&saved,p,hfx_fwb_loss,b,&b->decorated)||
       !hfx_fw_start(&b->worker,loss_capacity,loss_probes,hfx_fwb_drain,hfx_fwb_persist,hfx_fwb_end,b))return false;
    *out=hfx_ingress_abi(hfx_fwb_ingest,b);return true;
}
#endif
