#ifndef HFX_NDR_IOC_OWNER_SPAN_H
#define HFX_NDR_IOC_OWNER_SPAN_H
/* I40O: per-shard, single-owner metadata observer. No locks, allocations,
 * payload pointers, persistence or authority. Install only before first use.
 * SELECT is emitted while the owner holds the source ref. The sink MUST map
 * or independently retain that reference synchronously; fd/offset alone is
 * not durable identity. A failed sink poisons the complete observer epoch.
 * HOLD and SEAL are transient observation notices, NOT persistent node states.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef enum { HFX_IOC_SELECT=1,HFX_IOC_HOLD=2,HFX_IOC_SEAL=3 } HfxIocSpanKind;
typedef struct {
    uint64_t session,stream_offset,source_offset;
    uint32_t seq,length;
    int source_fd;
    unsigned direction;
    HfxIocSpanKind kind;
} HfxIocSpanEvent;
typedef bool (*HfxIocSpanSink)(void *,const HfxIocSpanEvent *);
typedef struct { HfxIocSpanSink sink;void *ctx;bool failed; } HfxIocSpanObserver;
typedef struct { uint64_t next;bool seen,held,sealed; } HfxIocSpanCursor;
static inline bool hfx_ioc_span_emit(HfxIocSpanObserver *o,const HfxIocSpanEvent *v){
    if(!o||!o->sink||o->failed)return false;
    if(!o->sink(o->ctx,v)){o->failed=true;return false;}
    return true;
}
static inline void hfx_ioc_span_hold(HfxIocSpanObserver *o,HfxIocSpanCursor *c,uint64_t session,unsigned dir){
    if(!o||!o->sink||!c||c->held)return;
    c->held=true;
    if(c->sealed){o->failed=true;return;}
    const HfxIocSpanEvent v={.session=session,.stream_offset=c->next,.source_fd=-1,.direction=dir,.kind=HFX_IOC_HOLD};
    (void)hfx_ioc_span_emit(o,&v);
}
static inline void hfx_ioc_span_selected(HfxIocSpanObserver *o,HfxIocSpanCursor *c,uint64_t session,unsigned dir,
        uint64_t stream,uint32_t seq,int fd,uint64_t offset,uint32_t len){
    if(!o||!o->sink||!c)return;
    if(c->sealed){o->failed=true;return;}
    if(c->held||o->failed)return;
    if(!session||dir>1||!len||stream!=c->next||stream>UINT64_MAX-len||offset>UINT64_MAX-len){
        hfx_ioc_span_hold(o,c,session,dir);return;
    }
    const HfxIocSpanEvent v={session,stream,offset,seq,len,fd,dir,HFX_IOC_SELECT};
    if(!hfx_ioc_span_emit(o,&v)){c->held=true;return;}
    c->seen=true;c->next+=len;
}
static inline void hfx_ioc_span_seal(HfxIocSpanObserver *o,HfxIocSpanCursor *c,uint64_t session,unsigned dir,bool incomplete){
    if(!o||!o->sink||!c||c->sealed)return;
    if(!c->seen&&!c->held)return;
    if(incomplete)hfx_ioc_span_hold(o,c,session,dir);
    const HfxIocSpanEvent v={.session=session,.stream_offset=c->next,.source_fd=-1,.direction=dir,.kind=HFX_IOC_SEAL};
    (void)hfx_ioc_span_emit(o,&v);c->sealed=true;
}
/* Native owner remembers only its last delivered span. If skipped bytes
 * predate that span, its existing overlap compare cannot certify them all. */
static inline bool hfx_ioc_span_overlap_proven(uint32_t skip,uint32_t old_seq,uint32_t old_len,uint32_t next_seq){
    return skip&&old_len&&skip<=old_len&&old_seq+old_len==next_seq;
}
/* Stable locator supplied by owning capture catalog. Capture ID is scoped by
 * the observer's external trusted run/shard identity, not by descriptor value.
 * This can refer to an immutable capture, or to an independently pinned frame.
 * The owning mapper is responsible for lease lifetime and later slab export. */
typedef struct {uint64_t capture,sequence,frame_offset;uint32_t section,interface,packet_offset;} HfxIocOwnerRef;
typedef bool (*HfxIocOwnerMap)(void *,int,uint64_t,uint32_t,HfxIocOwnerRef *);
typedef struct {
    uint64_t session,stream_offset;uint32_t seq,length;unsigned direction;
    HfxIocSpanKind kind;HfxIocOwnerRef ref;
} HfxIocOwnerRecord;
typedef struct {HfxIocOwnerRecord *records;size_t capacity,used;HfxIocOwnerMap map;void *ctx;} HfxIocOwnerLog;
/* Caller preallocates an independent log for each shard. Overflow or mapping
 * failure returns false; observer latches failure. No partial record commits.
 * A mapper returning false MUST NOT leave a lease behind. No fd is retained. */
static inline bool hfx_ioc_owner_log(void *ctx,const HfxIocSpanEvent *v){
    HfxIocOwnerLog *l=ctx;
    if(!l||!v||!l->records||l->used>=l->capacity||!v->session||v->direction>1)return false;
    HfxIocOwnerRecord r={.session=v->session,.stream_offset=v->stream_offset,.seq=v->seq,.length=v->length,.direction=v->direction,.kind=v->kind};
    if(v->kind==HFX_IOC_SELECT){
        if(!l->map||!v->length)return false;
    }else if(v->kind!=HFX_IOC_HOLD&&v->kind!=HFX_IOC_SEAL)return false;
    if(v->kind==HFX_IOC_SELECT){
        if(!l->map(l->ctx,v->source_fd,v->source_offset,v->length,&r.ref))return false;
        /* Mapper must validate all identities/ranges BEFORE taking a lease. */
    }
    l->records[l->used++]=r;return true;
}
#endif
