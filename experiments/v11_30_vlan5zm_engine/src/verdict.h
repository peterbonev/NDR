#ifndef NDR_5Z_VERDICT_H
#define NDR_5Z_VERDICT_H
/* NxResult must precede this header. Sidecar shares the existing slot lease.
 * Only exclusive writer initializes. Reads require a current pin or claim.
 * Do not copy lease tokens as ownership; do not retain borrowed pointers. */
#include "admission.h"
#include "ndr_slot_lease.h"
typedef struct {
    NxResult result;
    uint64_t generation;
    size_t inspected,captured,wire;
    unsigned permissions;
    bool forensic,header_only,evidence_complete,envelope_valid;
} NzVerdict;
/* No forensic prefix skipping: a full capture may still be snaplen truncated
 * on the wire. Retention is independently confirmed by the evidence sink. */
static inline NzVerdict nz_make(NdrSlotToken t,NxResult r,bool ep,size_t n,size_t cap,size_t wire,
                               bool forensic,bool header_only,bool retained){
    NzVerdict v={.result=r,.generation=t.generation,.inspected=n,.captured=cap,.wire=wire,
        .permissions=NY_EVIDENCE,.forensic=forensic,.header_only=header_only};
    v.envelope_valid=t.generation&&t.generation<=NS_GEN_MAX&&wire&&n<=cap&&cap<=wire&&
        (!forensic||(!header_only&&n==cap))&&(!header_only||!forensic)&&
        (n==cap||header_only);
    v.evidence_complete=v.envelope_valid&&retained;
    if(!v.envelope_valid||(forensic&&!v.evidence_complete))return v;
    /* The decoder's offsets use original captured-link coordinates. */
    if(r.status==NX_OK&&(r.end>wire||r.l4>n||r.l3>n||
       (r.extent==NX_OK&&r.end>n)))return v;
    if(r.status==NX_FRAGMENT&&(r.end>wire||r.l3>n||r.l3>r.end))return v;
    v.permissions=ny_policy(r,ep);
    /* A header-only decision is not authorization for L7, even when IP
       is entirely inside the inspected prefix (e.g. missing padding). */
    if(header_only)v.permissions&=~(NY_FLOW|NY_L7_CANDIDATE);
    return v;
}
/* Caller already holds the matching lease. This check is not a pin. */
static inline bool nz_allows(const NzVerdict *v,NdrSlotToken t,unsigned mask){
    return t.generation&&v->generation==t.generation&&mask&&
           (v->permissions&mask)==mask;
}
/* Preserve rejected raw evidence; never infer endpoint identity from it. */
static inline unsigned nz_shard(const NzVerdict *v,NdrSlotToken t,uint64_t endpoint_hash,
                                uint64_t sequence,unsigned shards){
    if(!shards)return 0;
    return (unsigned)((nz_allows(v,t,NY_ENDPOINT)?endpoint_hash:sequence)%shards);
}
#endif
