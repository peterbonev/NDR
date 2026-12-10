#ifndef HFX_NDR_IOC_CATALOG_LIVE_H
#define HFX_NDR_IOC_CATALOG_LIVE_H
/* Explicit pool binding avoids using the worker's mutable thread-local pool
 * pointer for cold export. Include with native frame-pool declarations. */
#include "ndr_frame_pool.h"
#include "ndr_ioc_catalog.h"
_Static_assert(HFX_FP_VFD==PP_VFD,"live descriptor mismatch");
static inline bool pp_live_pin(void*v,uint64_t t,uint32_t*n){
 HfxFramePool*p=v;uint32_t ix,off;uint64_t gen;
 if(!n||!p||!p->arena.base||!hfx_fp_unpack(p,t,&ix,&off,&gen)||off||gen>HFX_FP_MAX_GENERATION||!hfx_fp_hold(p,t))return false;
 *n=hfx_fp_blocks(p)[ix].length;return true;
}
static inline bool pp_live_drop(void*v,uint64_t t){return hfx_fp_drop(v,t);}
static inline bool pp_live_read(void*v,uint64_t t,uint8_t*b,uint32_t n){return hfx_fp_read(v,b,n,t)==(ssize_t)n;}
static inline pp_pool pp_live_pool(HfxFramePool*p){return (pp_pool){pp_live_pin,pp_live_drop,pp_live_read,p};}
#endif
