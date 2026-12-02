/* V11.30B.3a: single cold consumer, bounded batches, no hot-path I/O.
 * Uses the existing journal codec; shadow state commits only after fsync.
 * No signature or capture completeness claim. Caller owns both distinct
 * fresh sinks, their identities, and quiescent shutdown. */
#ifndef NDR_FORENSIC_BATCH_H
#define NDR_FORENSIC_BATCH_H
#include "ndr_forensic_pool.h"
#include "ndr_forensic_sink.h"
#define HFX_FB_MAX 64u

typedef struct {
    HfxForensicPool *pool;
    HfxFsSink *primary,*failure;
    uint32_t cursor,limit;
    uint64_t batches,confirmed,uncertain,loss_logged,unlogged,finish_errors;
    bool degraded,ended;
    HfxForensicLease leases[HFX_FB_MAX];
} HfxForensicBatch;
typedef struct { uint32_t claimed,confirmed,uncertain; } HfxFbResult;

static inline bool hfx_fb_init(HfxForensicBatch *c,HfxForensicPool *p,HfxFsSink *a,HfxFsSink *b,uint32_t limit){
    struct stat x,y;
    if(!c||!p||!p->slots||!a||!b||a==b||!limit||limit>HFX_FB_MAX||
       a->fd<0||b->fd<0||a->failed||b->failed||a->ended||b->ended||a->records||b->records||
       fstat(a->fd,&x)||fstat(b->fd,&y)||!S_ISREG(x.st_mode)||!S_ISREG(y.st_mode)||
       (x.st_dev==y.st_dev&&x.st_ino==y.st_ino))return false;
    memset(c,0,sizeof *c);c->pool=p;c->primary=a;c->failure=b;c->limit=limit;return true;
}
static inline HfxFsMeta hfx_fb_meta(const HfxForensicMeta *m){
    return (HfxFsMeta){.sequence=m->sequence,.mode_epoch=m->mode_epoch,.original_ns=m->original_ns,
        .receive_utc_ns=m->receive_utc_ns,.receive_mono_ns=m->receive_mono_ns,.source=m->source,
        .interface_id=m->interface_id,.section=m->section,.dlt=m->dlt,.captured_len=m->captured_len,
        .wire_len=m->wire_len,.available_len=m->available_len,.original_present=m->original_present,
        .original_required=m->original_required};
}
/* Internal staging only: never use this result as a durability ACK. */
static inline bool hfx_fb_stage(HfxFsSink *s,const HfxForensicLease *l){
    HfxFsMeta m=hfx_fb_meta(&l->meta);uint8_t h[HFX_FS_RECORD],d[32];
    if(s->records==UINT64_MAX||!m.sequence||!m.mode_epoch||m.available_len>HFX_FS_MAX_FRAME||
       (m.available_len&&!l->bytes)||l->flags!=hfx_fs_frame_flags(&m))return false;
    hfx_fs_base(h,s,HFX_FS_FRAME,l->flags,m.available_len);
    h[9]=(uint8_t)((m.original_present?1u:0u)|(m.original_required?2u:0u));
    hfx_fs_u64(h+64,m.sequence);hfx_fs_u64(h+72,m.mode_epoch);hfx_fs_u64(h+80,m.original_ns);
    hfx_fs_u64(h+88,m.receive_utc_ns);hfx_fs_u64(h+96,m.receive_mono_ns);
    hfx_fs_u32(h+104,m.source);hfx_fs_u32(h+108,m.interface_id);hfx_fs_u32(h+112,m.section);
    hfx_fs_u32(h+116,m.dlt);hfx_fs_u32(h+120,m.captured_len);hfx_fs_u32(h+124,m.wire_len);
    if(!hfx_fs_hash(h,sizeof h,l->bytes,m.available_len,d)||!hfx_fs_write(s->fd,h,sizeof h)||
       (m.available_len&&!hfx_fs_write(s->fd,l->bytes,m.available_len))||!hfx_fs_write(s->fd,d,32))return false;
    memcpy(s->chain,d,32);s->records++;s->frames++;return true;
}
/* Cold external loss notification. Caller supplies exact source/epoch scope.
 * Does not count bytes twice if the pool already recorded a missed frame. */
static inline bool hfx_fb_note_loss(HfxForensicBatch *c,const HfxFsLoss *loss){
    if(!c||!c->pool||c->ended||!hfx_fs_loss_valid(loss))return false;
    c->degraded=true;hfx_f_loss(c->pool,loss->flags,0);
    if(hfx_fs_loss_record(c->failure,loss)){c->loss_logged++;return true;}
    c->unlogged++;return false;
}
/* Bounded discovery: one scan of at most capacity slots, no FIFO. The caller
 * invokes this on readiness or shutdown. Only one cold consumer may call it.
 * Held leases remain immutable until the whole batch sync has succeeded or
 * failure was explicitly accounted for. A write/sync failure is ambiguous:
 * even a readable staged record does not count as a durable acknowledgement. */
static inline HfxFbResult hfx_fb_drain(HfxForensicBatch *c){
    HfxFbResult r={0};
    if(!c||!c->pool||c->ended)return r;
    HfxForensicPool *p=c->pool;
    for(uint32_t j=0;j<p->capacity&&r.claimed<c->limit;j++){
        uint32_t i=c->cursor;c->cursor=(i+1u)%p->capacity;HfxForensicRef ref;
        if(hfx_f_pending(p,i,HFX_F_EVIDENCE,&ref)&&hfx_f_claim(p,ref,HFX_F_EVIDENCE,&c->leases[r.claimed]))r.claimed++;
    }
    if(!r.claimed)return r;
    HfxFsSink *s=c->primary,shadow=*s;
    bool ok=!s->failed&&!s->ended&&s->fd>=0;
    for(uint32_t i=0;ok&&i<r.claimed;i++)ok=hfx_fb_stage(&shadow,&c->leases[i]);
    if(ok)ok=hfx_fs_sync(s->fd);
    if(ok){*s=shadow;c->batches++;c->confirmed+=r.claimed;r.confirmed=r.claimed;}
    else{s->failed=true;c->degraded=true;c->uncertain+=r.claimed;r.uncertain=r.claimed;}
    for(uint32_t i=0;i<r.claimed;i++){
        HfxForensicLease *l=&c->leases[i];
        if(!ok){
            /* Unknown actual disk loss: a whole or partial record may exist.
             * The loss record means NO confirmed durability for this frame. */
            HfxFsLoss loss={.first_sequence=l->meta.sequence,.last_sequence=l->meta.sequence,
                .mode_epoch=l->meta.mode_epoch,.count=1,.source=l->meta.source,
                .interface_id=l->meta.interface_id,.section=l->meta.section,
                .flags=HFX_F_STORAGE,.sequence_known=true,.bytes_known=false};
            (void)hfx_fb_note_loss(c,&loss);
        }
        if(!hfx_f_finish(p,l->ref,HFX_F_EVIDENCE,ok)){
            c->finish_errors++;c->degraded=true;hfx_f_loss(p,HFX_F_BAD_INPUT,0);
        }
        memset(l,0,sizeof *l);
    }
    return r;
}
/* Quiescent only. Failure journal may still be closed after primary failure.
 * Completeness is conservative and unsigned, not a seal or legal claim. */
static inline bool hfx_fb_end(HfxForensicBatch *c){
    if(!c||!c->pool||c->ended)return false;
    HfxForensicPool *p=c->pool;
    for(uint32_t i=0;i<p->capacity;i++)if(atomic_load(&p->slots[i].control)&HFX_F_MASK)return false;
    bool a=hfx_fs_end(c->primary),b=hfx_fs_end(c->failure);c->ended=true;
    if(!a||!b)c->degraded=true;
    return a&&b&&!c->degraded&&!c->unlogged&&!c->finish_errors&&c->confirmed>0&&
        c->primary->frames==c->confirmed&&c->failure->losses==0&&hfx_f_complete(p);
}
#endif
