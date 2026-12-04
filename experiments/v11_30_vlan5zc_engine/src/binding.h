#ifndef NDR_5ZB_BINDING_H
#define NDR_5ZB_BINDING_H
#include "adapter.h"
/* Offline full-read cutover. No prefix authorization and no claim that an
 * immutable source file is a durable forensic evidence store. */
static inline NzVerdict nb_full(NdrSlotToken t,PacketRecord *p,const uint8_t *frame,
                              size_t n,size_t cap,size_t wire,unsigned dlt,uint64_t scope){
    return nz_decode(t,p,frame,n,cap,wire,dlt,NULL,true,scope,false,false,false,false);
}
static inline bool nb_endpoint(const NzVerdict *v,NdrSlotToken t){
    return nz_allows(v,t,NY_ENDPOINT);
}
static inline bool nb_flow(const NzVerdict *v,NdrSlotToken t){
    return nz_allows(v,t,NY_ENDPOINT|NY_FLOW);
}
static inline bool nb_l7(const NzVerdict *v,NdrSlotToken t){
    return nz_allows(v,t,NY_ENDPOINT|NY_FLOW|NY_L7_CANDIDATE);
}
/* Classification of every accepted capture, independent of alarm state. */
typedef enum { NB_NON_IP, NB_POLICY_HOLD, NB_ENDPOINT_ONLY, NB_FULL_FLOW } NbClass;
static inline NbClass nb_class(const NzVerdict *v,NdrSlotToken t){
    if(nb_flow(v,t))return NB_FULL_FLOW;
    if(nb_endpoint(v,t))return NB_ENDPOINT_ONLY;
    if(t.generation&&v->generation==t.generation&&v->result.status==NX_NON_IP)return NB_NON_IP;
    return NB_POLICY_HOLD;
}
/* A stale verdict must never admit a packet. Saturation-safe conservation. */
static inline bool nb_conserved(uint64_t accepted,uint64_t non_ip,uint64_t held,uint64_t finished){
    return non_ip<=accepted&&held<=accepted-non_ip&&finished==accepted-non_ip-held;
}
/* Every admitted capture must visit both accounting tracks, even HOLD.
 * Classification agreement is independent of endpoint/session permissions. */
static inline bool nb_counts_complete(uint64_t accepted,const uint64_t counts[4],uint64_t tracks[2][4]){
    uint64_t remaining=accepted;
    for(unsigned k=0;k<4;k++){
        if(counts[k]>remaining||tracks[0][k]!=counts[k]||tracks[1][k]!=counts[k])return false;
        remaining-=counts[k];
    }
    return remaining==0;
}
#endif
