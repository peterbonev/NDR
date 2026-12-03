/* V11.30B.3b-pre: common native C11 ingress ABI. Forensic default, fast opt-out.
 * No crypto, pool dependency, allocation or I/O in this base header.
 * Frame view is borrowed for the synchronous call only; never mutate it.
 * Native ABI v1, not a portable disk or wire format. */
#ifndef NDR_INGRESS_ABI_H
#define NDR_INGRESS_ABI_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define HFX_INGRESS_ABI_VERSION 1u

typedef struct {
    const uint8_t *bytes;
    uint64_t sequence,mode_epoch,original_ns,receive_utc_ns,receive_mono_ns;
    uint32_t source,interface_id,section,dlt,captured_len,wire_len,available_len;
    bool original_present,original_required;
} HfxIngressFrame;
typedef bool (*HfxIngressFn)(void *,const HfxIngressFrame *);
typedef struct {
    uint32_t version,size;
    HfxIngressFn ingest;
    void *context;
} HfxIngressAbi;
typedef enum { HFX_INGRESS_FORENSIC=0,HFX_INGRESS_FAST=1 } HfxIngressMode;
typedef struct { HfxIngressMode mode; bool specified; } HfxIngressConfig;
typedef enum { HFX_INGRESS_READY=0,HFX_INGRESS_INVALID=1,HFX_INGRESS_FORENSIC_HOLD=2 } HfxIngressStart;
static inline HfxIngressAbi hfx_ingress_abi(HfxIngressFn fn,void *context){
    return (HfxIngressAbi){HFX_INGRESS_ABI_VERSION,(uint32_t)sizeof(HfxIngressAbi),fn,context};
}
static inline bool hfx_ingress_valid(const HfxIngressAbi *a){
    return a&&a->version==HFX_INGRESS_ABI_VERSION&&a->size==sizeof *a&&a->ingest;
}
/* Caller maps --mode or the legacy --forensic-mode flag into this parser.
 * Duplicate selections fail, including aliases. Zero initialization defaults ON. */
static inline bool hfx_ingress_parse(HfxIngressConfig *c,const char *value,bool legacy){
    if(!c||!value||c->specified)return false;
    HfxIngressMode mode;
    if(!strcmp(value,legacy?"on":"forensic"))mode=HFX_INGRESS_FORENSIC;
    else if(!strcmp(value,legacy?"off":"fast"))mode=HFX_INGRESS_FAST;
    else return false;
    c->mode=mode;c->specified=true;return true;
}
/* Select once at startup (or future qualified epoch boundary). Fast uses
 * the exact base function/context, not a decorator that branches per packet.
 * On failure no callable ABI is returned, never silently downgrade. */
static inline HfxIngressStart hfx_ingress_select(const HfxIngressConfig *c,const HfxIngressAbi *base,
        const HfxIngressAbi *decorated,bool forensic_ready,HfxIngressAbi *out){
    if(!out)return HFX_INGRESS_INVALID;
    HfxIngressAbi b=base?*base:(HfxIngressAbi){0},d=decorated?*decorated:(HfxIngressAbi){0};
    *out=(HfxIngressAbi){0};
    if(!c||!hfx_ingress_valid(&b)||(c->mode!=HFX_INGRESS_FAST&&c->mode!=HFX_INGRESS_FORENSIC))return HFX_INGRESS_INVALID;
    if(c->mode==HFX_INGRESS_FAST){*out=b;return HFX_INGRESS_READY;}
    if(!forensic_ready||!hfx_ingress_valid(&d)||d.ingest==b.ingest)return HFX_INGRESS_FORENSIC_HOLD;
    *out=d;return HFX_INGRESS_READY;
}
#endif
