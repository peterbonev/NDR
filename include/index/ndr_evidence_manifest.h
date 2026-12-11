#ifndef NDR_EVIDENCE_MANIFEST_H
#define NDR_EVIDENCE_MANIFEST_H
/* Offline candidate, no storage or retention authority. Caller certifies
 * decoder-derived flow, connection epoch and payload boundaries, owns the
 * lease during sealing, and keeps the trusted descriptor/manifest seals.
 * SHA-256 is unkeyed integrity, not authentication. Fast mode hashes nothing. */
#include "ndr_evidence_integrity.h"
typedef struct {
    uint64_t realm,connection;
    uint8_t version,protocol,tags,src[16],dst[16];
    uint16_t sport,dport,tpid[4],vid[4];
} NdrEvFlow;
typedef struct {
    uint8_t run[16];
    uint64_t ordinal,receive_ns,capture_ns,offset,generation;
    uint32_t slot,source,section,iface,dlt,cap,wire;
    NdrEvFlow flow;
} NdrEvRef;
typedef struct {NdrEvRef ref;NdrEvidenceSeal bytes;uint8_t binding[32];bool valid;} NdrEvDescriptor;
typedef enum {NDR_EV_ATTACK=1,NDR_EV_QUARANTINE=2} NdrEvReason;
typedef struct {uint8_t run[16];NdrEvFlow flow;uint64_t authority,first_ns,last_ns;NdrEvReason reason;bool reverse;} NdrEvPermit;
typedef struct {uint32_t packet,offset,length;uint64_t stream_offset;} NdrEvSpan;
typedef bool (*NdrEvRead)(void*,const NdrEvRef*,uint8_t*,size_t);
static inline bool ndr_ev_nonzero(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return true;return false;}
static inline bool ndr_ev_flow_valid(const NdrEvFlow*f){
    if(!f||!f->connection||(f->version!=4&&f->version!=6)||(f->protocol!=6&&f->protocol!=17)||f->tags>4)return false;
    if(f->version==4&&(ndr_ev_nonzero(f->src+4,12)||ndr_ev_nonzero(f->dst+4,12)))return false;
    for(unsigned i=0;i<4;i++){if(i<f->tags){if((f->tpid[i]!=0x8100&&f->tpid[i]!=0x88a8&&f->tpid[i]!=0x9100)||f->vid[i]>=4095)return false;}else if(f->tpid[i]||f->vid[i])return false;}
    return true;
}
static inline bool ndr_ev_flow_equal(const NdrEvFlow*a,const NdrEvFlow*b,bool reverse){
    return ndr_ev_flow_valid(a)&&ndr_ev_flow_valid(b)&&a->realm==b->realm&&a->connection==b->connection&&a->version==b->version&&a->protocol==b->protocol&&a->tags==b->tags&&
        !memcmp(a->tpid,b->tpid,sizeof a->tpid)&&!memcmp(a->vid,b->vid,sizeof a->vid)&&
        a->sport==(reverse?b->dport:b->sport)&&a->dport==(reverse?b->sport:b->dport)&&
        !memcmp(a->src,reverse?b->dst:b->src,16)&&!memcmp(a->dst,reverse?b->src:b->dst,16);
}
static inline bool ndr_ev_ref_valid(const NdrEvRef*r){
    return r&&ndr_ev_nonzero(r->run,16)&&r->ordinal&&r->generation&&r->generation<=(UINT64_MAX>>16)&&r->wire&&r->cap<=r->wire&&r->offset<=UINT64_MAX-r->cap&&
        (r->dlt==1||r->dlt==101||r->dlt==113||r->dlt==276)&&ndr_ev_flow_valid(&r->flow);
}
/* Explicit, endian-independent field encoding. Never hash struct padding. */
static inline void ndr_ev_put(uint8_t**p,uint64_t v,unsigned n){while(n){--n;*(*p)++=(uint8_t)(v>>(8*n));}}
static inline void ndr_ev_copy(uint8_t**p,const uint8_t*s,size_t n){memcpy(*p,s,n);*p+=n;}
static inline bool ndr_ev_bind(const NdrEvDescriptor*d,uint8_t out[32]){
    const NdrEvRef*r=&d->ref;const NdrEvFlow*f=&r->flow;uint8_t b[196],*p=b;
    ndr_ev_copy(&p,(const uint8_t*)"NDR-EV-1",8);ndr_ev_copy(&p,r->run,16);
    ndr_ev_put(&p,r->ordinal,8);ndr_ev_put(&p,r->receive_ns,8);ndr_ev_put(&p,r->capture_ns,8);ndr_ev_put(&p,r->offset,8);ndr_ev_put(&p,r->generation,8);
    ndr_ev_put(&p,r->slot,4);ndr_ev_put(&p,r->source,4);ndr_ev_put(&p,r->section,4);ndr_ev_put(&p,r->iface,4);ndr_ev_put(&p,r->dlt,4);ndr_ev_put(&p,r->cap,4);ndr_ev_put(&p,r->wire,4);
    ndr_ev_put(&p,f->realm,8);ndr_ev_put(&p,f->connection,8);ndr_ev_put(&p,f->version,1);ndr_ev_put(&p,f->protocol,1);ndr_ev_put(&p,f->tags,1);ndr_ev_copy(&p,f->src,16);ndr_ev_copy(&p,f->dst,16);
    ndr_ev_put(&p,f->sport,2);ndr_ev_put(&p,f->dport,2);for(unsigned i=0;i<4;i++){ndr_ev_put(&p,f->tpid[i],2);ndr_ev_put(&p,f->vid[i],2);}
    ndr_ev_put(&p,d->bytes.mode,1);ndr_ev_copy(&p,d->bytes.digest,32);
    return NDR_EVIDENCE_HASH(b,(size_t)(p-b),out)!=NULL;
}
static inline bool ndr_ev_descriptor(NdrEvDescriptor*d,const NdrEvRef*r,NdrEvidenceMode mode,const void*bytes,size_t n){
    if(!d)return false;
    *d=(NdrEvDescriptor){0};if(!ndr_ev_ref_valid(r)||n!=r->cap)return false;
    d->ref=*r;if(!ndr_evidence_seal(&d->bytes,mode,bytes,n))return false;
    if(mode==NDR_FORENSIC&&!ndr_ev_bind(d,d->binding))return false;
    d->valid=true;return true;
}
static inline bool ndr_ev_verify(const NdrEvDescriptor*d,NdrEvidenceMode mode,const void*bytes,size_t n){
    if(!d||!d->valid||!ndr_ev_ref_valid(&d->ref)||n!=d->ref.cap||!ndr_evidence_verify(&d->bytes,mode,bytes,n))return false;
    if(mode==NDR_FAST)return !ndr_ev_nonzero(d->binding,32);
    uint8_t b[32];return mode==NDR_FORENSIC&&ndr_ev_bind(d,b)&&CRYPTO_memcmp(b,d->binding,32)==0;
}
/* An exact-generation lease match is needed for live descriptor access.
 * Persisted offset references keep the old generation as identity. */
static inline bool ndr_ev_lease(const NdrEvDescriptor*d,const uint8_t run[16],uint32_t slot,uint64_t generation){
    return d&&d->valid&&run&&generation&&d->ref.slot==slot&&d->ref.generation==generation&&!memcmp(d->ref.run,run,16);
}
/* Exact full-flow selection only. An independently authorized permit is
 * required; this predicate cannot create one. No port-only wildcard. */
static inline bool ndr_ev_allowed(const NdrEvPermit*a,const NdrEvRef*r){
    return a&&ndr_ev_ref_valid(r)&&a->authority&&(a->reason==NDR_EV_ATTACK||a->reason==NDR_EV_QUARANTINE)&&a->first_ns<=r->capture_ns&&r->capture_ns<=a->last_ns&&
        !memcmp(a->run,r->run,16)&&(ndr_ev_flow_equal(&a->flow,&r->flow,false)||(a->reverse&&ndr_ev_flow_equal(&a->flow,&r->flow,true)));
}
/* Validate selected, nonoverlapping reconstruction contributions, one full
 * frame at a time. Offsets are relative to the captured frame; stream
 * offsets start at zero. No output bytes written. Forensic manifest digest
 * commits to ordered descriptor bindings and span metadata. Caller compares
 * against a trusted expected digest; fast mode returns zero digest. */
static inline bool ndr_ev_manifest(const NdrEvDescriptor*d,size_t nd,const NdrEvSpan*s,size_t ns,const NdrEvPermit*a,NdrEvidenceMode mode,uint64_t total,NdrEvRead read,void*ctx,uint8_t*scratch,size_t cap,uint8_t out[32]){
    if(!out)return false;
    memset(out,0,32);if(!d||!nd||!s||!ns||!total||!read||!scratch||!a||(mode!=NDR_FAST&&mode!=NDR_FORENSIC))return false;
    uint8_t chain[32]={0};uint64_t at=0;
    if(mode==NDR_FORENSIC){uint8_t b[58],*q=b;ndr_ev_copy(&q,(const uint8_t*)"NDR-MF-1",8);ndr_ev_copy(&q,a->run,16);ndr_ev_put(&q,a->authority,8);ndr_ev_put(&q,a->first_ns,8);ndr_ev_put(&q,a->last_ns,8);ndr_ev_put(&q,total,8);ndr_ev_put(&q,a->reason,1);ndr_ev_put(&q,a->reverse,1);if(!NDR_EVIDENCE_HASH(b,sizeof b,chain))return false;}
    for(size_t i=0;i<ns;i++){
        const NdrEvSpan*z=&s[i];if(z->packet>=nd||!z->length||z->stream_offset!=at||z->length>total-at)return false;
        const NdrEvDescriptor*p=&d[z->packet];const NdrEvRef*r=&p->ref;
        if(!ndr_ev_allowed(a,r)||r->flow.protocol!=6||!ndr_ev_flow_equal(&a->flow,&r->flow,false)||r->cap>cap||z->offset>r->cap||z->length>r->cap-z->offset||!read(ctx,r,scratch,r->cap)||!ndr_ev_verify(p,mode,scratch,r->cap))return false;
        if(mode==NDR_FORENSIC){uint8_t b[96],*q=b;ndr_ev_copy(&q,(const uint8_t*)"NDR-SP-1",8);ndr_ev_copy(&q,chain,32);ndr_ev_copy(&q,p->binding,32);ndr_ev_put(&q,z->stream_offset,8);ndr_ev_put(&q,z->offset,4);ndr_ev_put(&q,z->length,4);ndr_ev_put(&q,total,8);if(!NDR_EVIDENCE_HASH(b,sizeof b,chain))return false;}
        at+=z->length;
    }
    if(at!=total)return false;
    memcpy(out,chain,32);return true;
}
#endif
