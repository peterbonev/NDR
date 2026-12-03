/* Portable VLAN evidence extension v1; not a replacement for the signed journal.
 * Encode from immutable bytes, then bind extension AND bytes in forensic chain.
 * FAST does not call this API. No allocation, I/O, or crypto here. */
#ifndef HFX_NDR_VLAN_EVIDENCE_H
#define HFX_NDR_VLAN_EVIDENCE_H
#include "ndr_vlan.h"
#include <string.h>
#define HFX_VLAN_EVIDENCE_SIZE 80u
typedef enum { HFX_VE_OFFLINE=0,HFX_VE_UNTAGGED,HFX_VE_TAG_KNOWN,HFX_VE_TAG_UNKNOWN,HFX_VE_AUX_INVALID } HfxVeAux;
typedef struct {
    uint64_t namespace_id;
    uint32_t source,interface_id,section,dlt,captured,wire;
    HfxVeAux aux;
    uint16_t tpid,tci;
} HfxVeInput;
static inline void hfx_ve_put(uint8_t *p,uint64_t v,unsigned n){
    for(unsigned i=0;i<n;i++)p[i]=(uint8_t)(v>>(8u*(n-1u-i)));
}
static inline uint64_t hfx_ve_get(const uint8_t *p,unsigned n){
    uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;
}
/* Output must be disjoint from frame and input. Failed encode leaves output unchanged.
 * n is the actual available byte count, not the declared captured length. */
static inline bool hfx_ve_encode(uint8_t out[HFX_VLAN_EVIDENCE_SIZE],const HfxVeInput *in,const uint8_t *frame,size_t n){
    if(!out||!in||(!frame&&n)||n>in->captured||in->captured>in->wire||
       (unsigned)in->aux>HFX_VE_AUX_INVALID)return false;
    if(in->aux!=HFX_VE_TAG_KNOWN&&in->tpid)return false;
    if(in->aux!=HFX_VE_TAG_KNOWN&&in->aux!=HFX_VE_TAG_UNKNOWN&&in->tci)return false;
    HfxVlanAux aux={in->aux==HFX_VE_TAG_KNOWN||in->aux==HFX_VE_TAG_UNKNOWN,in->aux==HFX_VE_TAG_KNOWN,in->tpid,in->tci};
    HfxVlanView v={0};
    if(in->aux==HFX_VE_AUX_INVALID)v.status=HFX_VLAN_AUX_UNKNOWN;
    else v=hfx_vlan_parse(frame,n,in->dlt,&aux);
    uint8_t b[HFX_VLAN_EVIDENCE_SIZE]={ 'V','L','A','N',1, (uint8_t)v.status,v.stack.count,(uint8_t)in->aux };
    hfx_ve_put(b+8,in->namespace_id,8);hfx_ve_put(b+16,in->source,4);
    hfx_ve_put(b+20,in->interface_id,4);hfx_ve_put(b+24,in->section,4);
    hfx_ve_put(b+28,in->dlt,4);hfx_ve_put(b+32,in->captured,4);
    hfx_ve_put(b+36,in->wire,4);hfx_ve_put(b+40,n,4);
    hfx_ve_put(b+44,in->tpid,2);hfx_ve_put(b+46,in->tci,2);
    hfx_ve_put(b+48,v.l3,4);hfx_ve_put(b+52,v.type,2);
    b[54]=v.domain.count;
    for(unsigned i=0;i<v.stack.count;i++){
        uint8_t *t=b+56+5*i;hfx_ve_put(t,v.stack.tag[i].tpid,2);
        hfx_ve_put(t+2,v.stack.tag[i].tci,2);t[4]=v.stack.tag[i].auxiliary?1u:0u;
    }
    memcpy(out,b,sizeof b);return true;
}
/* Independent canonical reparse. Provenance must come from the authenticated
 * enclosing record, not from the untrusted extension itself. */
static inline bool hfx_ve_verify(const uint8_t *record,size_t len,const HfxVeInput *expected,const uint8_t *frame,size_t n){
    uint8_t b[HFX_VLAN_EVIDENCE_SIZE];
    return record&&len==sizeof b&&hfx_ve_encode(b,expected,frame,n)&&memcmp(b,record,sizeof b)==0;
}
#endif
