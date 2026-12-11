#ifndef HFX_NDR_PERSISTENT_RETENTION_H
#define HFX_NDR_PERSISTENT_RETENTION_H
#include "ndr_retention.h"
#include "ndr_persistent_slab.h"
/* Cold export only. Caller chooses an issued retention ref and trusted now.
 * Hold a bucket pin across synchronous commit; pressure stays visible to writer.
 * No retry, scheduler or implicit retention coverage. */
static inline HfxPsStatus hfx_ps_export_retained(HfxPsSlab*s,HfxRetention*r,const HfxSlabDirectory*d,HfxSlabRef ref,uint64_t now,HfxPersistentRef*out){
    if(out)*out=(HfxPersistentRef){0};
    if(!s||!r||!d||!out||!s->writable||s->owner!=r->owner||memcmp(s->boot+32,d->namespace_id,16))return HFX_PS_INVALID;
    HfxRetView v={0};if(!hfx_ret_pin(r,d,ref,now,&v))return HFX_PS_INVALID;
    const HfxRetRecord*q=v.record;
    HfxPsRecord p={q->mono,q->utc,q->original,q->source_offset,q->section,q->wire,q->cap,q->dlt,q->iface};
    HfxPsStatus z=hfx_ps_append(s,&p,v.data,out);
    if(!hfx_ret_drop(&v))return HFX_PS_IO;
    return z;
}
#endif
