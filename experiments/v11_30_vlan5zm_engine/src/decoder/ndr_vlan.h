/* Canonical bounded read-only VLAN decoder and exact domain identity.
 * DLT Ethernet, Linux SLL/SLL2 and raw IP. TPID+VID order is identity;
 * PCP/DEI and capture provenance are observation metadata. VID zero is
 * unresolved priority-tagged domain unless an explicit PVID policy maps it.
 * No packet-byte writes, allocation, cryptographic hash, or system calls. */
#ifndef HFX_NDR_VLAN_H
#define HFX_NDR_VLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define HFX_VLAN_MAX 4u
#define HFX_VLAN_TPID_C UINT16_C(0x8100)
#define HFX_VLAN_TPID_S UINT16_C(0x88a8)
#define HFX_VLAN_TPID_ALT UINT16_C(0x9100)
typedef struct { uint16_t tpid, tci; bool auxiliary; } HfxVlanTag;
typedef struct { uint8_t count; HfxVlanTag tag[HFX_VLAN_MAX]; } HfxVlanStack;
typedef struct { uint64_t namespace_id; uint8_t count; uint16_t tpid[HFX_VLAN_MAX],vid[HFX_VLAN_MAX]; } HfxVlanDomain;
typedef struct { bool present,tpid_known; uint16_t tpid,tci; } HfxVlanAux;
typedef enum { HFX_VLAN_OK=0,HFX_VLAN_SHORT,HFX_VLAN_DEPTH,HFX_VLAN_RESERVED,HFX_VLAN_DLT,HFX_VLAN_AUX_UNKNOWN,HFX_VLAN_NON_IP } HfxVlanStatus;
typedef struct { HfxVlanStatus status; HfxVlanStack stack; HfxVlanDomain domain; size_t l3; uint16_t type; } HfxVlanView;
static inline uint16_t hfx_vlan_be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static inline bool hfx_vlan_tpid(uint16_t t){return t==HFX_VLAN_TPID_C||t==HFX_VLAN_TPID_S||t==HFX_VLAN_TPID_ALT;}
static inline uint16_t hfx_vlan_vid(uint16_t tci){return tci&UINT16_C(0x0fff);}
static inline unsigned hfx_vlan_pcp(uint16_t tci){return tci>>13;}
static inline unsigned hfx_vlan_dei(uint16_t tci){return (tci>>12)&1u;}
static inline HfxVlanStatus hfx_vlan_add(HfxVlanView *v,uint16_t tpid,uint16_t tci,bool aux){
    unsigned i=v->stack.count;
    if(i>=HFX_VLAN_MAX)return HFX_VLAN_DEPTH;
    v->stack.tag[i]=(HfxVlanTag){tpid,tci,aux};v->stack.count++;
    if(hfx_vlan_vid(tci)==4095u)return HFX_VLAN_RESERVED;
    v->domain.tpid[i]=tpid;v->domain.vid[i]=hfx_vlan_vid(tci);v->domain.count++;
    return HFX_VLAN_OK;
}
/* The aux tag represents a stripped outer tag, not a byte insertion. Unknown
 * TPID is deliberately HOLD instead of guessed. In-band tags follow it. */
static inline HfxVlanView hfx_vlan_parse(const uint8_t *b,size_t n,unsigned dlt,const HfxVlanAux *aux){
    HfxVlanView v={0};size_t head,typ_off;
    if(!b&&n){v.status=HFX_VLAN_SHORT;return v;}
    switch(dlt){
    case 1:head=14;typ_off=12;break;
    case 113:head=16;typ_off=14;break;
    case 276:head=20;typ_off=0;break;
    case 101:if(aux&&aux->present){v.status=HFX_VLAN_AUX_UNKNOWN;return v;}
        if(!n){v.status=HFX_VLAN_SHORT;return v;}
        v.type=(b[0]>>4)==4?0x0800u:(b[0]>>4)==6?0x86ddu:0u;
        if(!v.type)v.status=HFX_VLAN_NON_IP;
        return v;
    default:v.status=HFX_VLAN_DLT;return v;
    }
    if(n<head){v.status=HFX_VLAN_SHORT;return v;}
    v.l3=head;v.type=hfx_vlan_be16(b+typ_off);
    if(aux&&aux->present){
        if(!aux->tpid_known||!hfx_vlan_tpid(aux->tpid)){
            v.stack.tag[0]=(HfxVlanTag){aux->tpid,aux->tci,true};v.stack.count=1;
            v.status=HFX_VLAN_AUX_UNKNOWN;return v;
        }
        v.status=hfx_vlan_add(&v,aux->tpid,aux->tci,true);if(v.status)return v;
    }
    while(hfx_vlan_tpid(v.type)){
        if(v.stack.count==HFX_VLAN_MAX){v.status=HFX_VLAN_DEPTH;return v;}
        if(n-v.l3<4){v.status=HFX_VLAN_SHORT;return v;}
        v.status=hfx_vlan_add(&v,v.type,hfx_vlan_be16(b+v.l3),false);
        v.type=hfx_vlan_be16(b+v.l3+2);v.l3+=4;
        if(v.status)return v;
    }
    if(v.type!=0x0800u&&v.type!=0x86ddu)v.status=HFX_VLAN_NON_IP;
    else if(n==v.l3)v.status=HFX_VLAN_SHORT;
    return v;
}
/* Per-run namespace. Independent offline inputs are isolated by default;
 * operator may explicitly designate all inputs as a shared L2 realm.
 * Live workers on a single interface must not partition by worker ID. */
static inline uint64_t hfx_vlan_namespace(bool shared,bool live,uint16_t source,uint16_t iface,uint32_t section){
    /* Engine source IDs are 0..7; shift source+1, reserve zero. */
    return shared||live?0:((uint64_t)section<<32)|(((uint64_t)source+1u)<<16)|iface;
}
static inline bool hfx_vlan_domain_valid(const HfxVlanDomain *d){
    if(!d||d->count>HFX_VLAN_MAX)return false;
    for(unsigned i=0;i<d->count;i++)if(!hfx_vlan_tpid(d->tpid[i])||d->vid[i]>=4095u)return false;
    return true;
}
static inline bool hfx_vlan_equal(const HfxVlanDomain *a,const HfxVlanDomain *b){
    if(!hfx_vlan_domain_valid(a)||!hfx_vlan_domain_valid(b)||a->count!=b->count||a->namespace_id!=b->namespace_id)return false;
    for(unsigned i=0;i<a->count;i++)if(a->tpid[i]!=b->tpid[i]||a->vid[i]!=b->vid[i])return false;
    return true;
}
/* Non-cryptographic index mixing only. Exact equality MUST be checked after
 * lookup. Empty stack in namespace zero preserves historical untagged hash values. */
static inline uint64_t hfx_vlan_mix(uint64_t h,const HfxVlanDomain *d){
    if(!hfx_vlan_domain_valid(d)||(!d->count&&!d->namespace_id))return h;
    const uint64_t prime=UINT64_C(1099511628211);
    h=(h^UINT64_C(0x76))*prime;
    for(unsigned i=0;i<8;i++)h=(h^(uint8_t)(d->namespace_id>>(8*i)))*prime;
    h=(h^d->count)*prime;
    for(unsigned i=0;i<d->count;i++){
        h=(h^(uint8_t)(d->tpid[i]>>8))*prime;h=(h^(uint8_t)d->tpid[i])*prime;
        h=(h^(uint8_t)(d->vid[i]>>8))*prime;h=(h^(uint8_t)d->vid[i])*prime;
    }
    return h;
}
#endif
