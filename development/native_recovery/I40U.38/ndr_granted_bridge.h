#ifndef NDR_GRANTED_BRIDGE_H
#define NDR_GRANTED_BRIDGE_H
/* Cold experimental adapter: identical U32 evidence verifier and absorption
 * contract; native identity and capacity come only from the committed grant.
 * Stable bridge address and exclusive serialized owner are required. */
#include "../I40U.32/ndr_ledger_bridge.h"
#include "hr_ndr_granted.h"
static inline bool ngb_open(Nlb*b,const Np*a,Ra*source,int dir,uint8_t*scratch,size_t cap,HRIdentityOwner*owner,const uint8_t key[16],const HRNdrGrantGeometry*geometry){
    if(!b)return false;
    *b=(Nlb){0};
    if(!a||!a->catalog||!a->count||!scratch||!cap||!owner||!key)return false;
    b->context=(NbContext){source,dir,a->catalog,a->count,scratch,cap};b->provenance=a;memcpy(b->namespace_id,a->ns,16);
    if(!nlb_bound(b))goto bad;
    for(size_t i=0;i<a->count;i++){const EtPrepare*p=a->catalog[i].p;if(!p||nb_find(&b->context,p->run,p->tx)!=&a->catalog[i])goto bad;}
    b->ledger=hr_ndr_ledger_open_granted(owner,key,b->namespace_id,geometry,nlb_verify,b);
    if(!b->ledger)goto bad;
    return true;
bad:*b=(Nlb){0};return false;
}
#endif
