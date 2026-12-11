#ifndef HFX_NDR_SLAB_BINDINGS_H
#define HFX_NDR_SLAB_BINDINGS_H
/* Include after history and L7 types. Cold layout registration only; no
 * directory lookups are inserted into existing single-owner hot paths. */
#include "ndr_slab_directory.h"
_Static_assert(2u+5u*HL_MAX_WORKERS<=HFX_SD_REGIONS,"history region directory capacity");
static inline bool hfx_sd_history(HfxSlabDirectory*d,HfxHistory*h){
    if(!h||!hl_layout_valid(h))return false;
    HfxSlabRegion r[HFX_SD_REGIONS];unsigned n=0;
#define HFX_SD_ADD(O,N,T,K,W) r[n++]=(HfxSlabRegion){(O),(N),sizeof(T),_Alignof(T),(K),(W)}
    HFX_SD_ADD(h->lane_off,h->workers,HlLane,HFX_SD_HISTORY_LANES,HFX_SD_SHARED);
    for(unsigned w=0;w<h->workers;w++){
        const HlLane*l=hl_lane(h,w);const HlTable*a=&l->host,*b=&l->svc;
        HFX_SD_ADD(a->scope_off,a->cap,HlScope,HFX_SD_HOST_SCOPE,w);
        HFX_SD_ADD(a->buckets_off,(size_t)a->cap*HL_RING,HlBucket,HFX_SD_HOST_BUCKET,w);
        HFX_SD_ADD(a->regs_off,(size_t)a->cap*HL_RING*HL_REGS,uint8_t,HFX_SD_HOST_REG,w);
        HFX_SD_ADD(b->scope_off,b->cap,HlScope,HFX_SD_SERVICE_SCOPE,w);
        HFX_SD_ADD(b->buckets_off,(size_t)b->cap*HL_RING,HlBucket,HFX_SD_SERVICE_BUCKET,w);
    }
    HFX_SD_ADD(h->scratch_off,h->scratch_cap,uint32_t,HFX_SD_HISTORY_SCRATCH,HFX_SD_SHARED);
    return hfx_sd_register(d,&h->arena,r,n);
}
static inline bool hfx_sd_l7(HfxSlabDirectory*d,HfxL7Engine*e,unsigned shard){
    if(!hfx_l7_layout_valid(e)||shard==HFX_SD_SHARED)return false;
    HfxSlabRegion r[6];unsigned n=0;
    HFX_SD_ADD(e->layout.sessions,HFX_L7_SESSIONS,HfxTcpSession,HFX_SD_TCP_SESSION,shard);
    HFX_SD_ADD(e->layout.flows,HFX_L7_FLOWS,HfxFlow,HFX_SD_FLOW,shard);
    HFX_SD_ADD(e->layout.handshakes,HFX_L7_HANDSHAKES,HfxHandshake,HFX_SD_HANDSHAKE,shard);
    HFX_SD_ADD(e->layout.events,HFX_L7_EVENTS,HfxHttpEvent,HFX_SD_HTTP_EVENT,shard);
    HFX_SD_ADD(e->layout.fragments,HFX_IP_FRAG_ASMS,HfxIpFragAsm,HFX_SD_FRAGMENT,shard);
    HFX_SD_ADD(e->layout.dns,HFX_DNS_SLOTS,HfxDnsTxn,HFX_SD_DNS,shard);
#undef HFX_SD_ADD
    return hfx_sd_register(d,&e->arena,r,n);
}
#endif
