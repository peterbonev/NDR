#ifndef NDR_SORT_KEY_H
#define NDR_SORT_KEY_H
#include "ndr_slot_lease.h"
#include <stdlib.h>
/* All ordering keys are copied while pinned. No heap operation dereferences a slot. */
typedef struct { uint64_t event_ns, sequence; NdrSlotToken token; uint32_t index; } NdrSortKey;
typedef struct { NdrSlotToken token; uint32_t index; } NdrBatchRef;
static inline int ndr_key_cmp(const void *av,const void *bv){
    const NdrSortKey *a=av,*b=bv;
    if(a->event_ns!=b->event_ns)return a->event_ns<b->event_ns?-1:1;
    if(a->sequence!=b->sequence)return a->sequence<b->sequence?-1:1;
    return 0;
}
static inline void ndr_key_swap(NdrSortKey *a,NdrSortKey *b){NdrSortKey t=*a;*a=*b;*b=t;}
static inline void ndr_key_down(NdrSortKey *a,unsigned n){
    for(unsigned j=0;;){unsigned left=2u*j+1u;if(left>=n)break;unsigned max=left,right=left+1u;
        if(right<n&&ndr_key_cmp(&a[left],&a[right])<0)max=right;
        if(ndr_key_cmp(&a[j],&a[max])>=0)break;
        ndr_key_swap(&a[j],&a[max]);j=max;}
}
static inline void ndr_key_offer(NdrSortKey *a,unsigned *n,unsigned cap,NdrSortKey k){
    if(!cap)return;
    if(*n<cap){unsigned j=(*n)++;a[j]=k;while(j){unsigned p=(j-1u)/2u;if(ndr_key_cmp(&a[p],&a[j])>=0)break;ndr_key_swap(&a[p],&a[j]);j=p;}}
    else if(ndr_key_cmp(&k,&a[0])<0){a[0]=k;ndr_key_down(a,*n);}
}
static inline NdrBatchRef ndr_key_ref(NdrSortKey k){return (NdrBatchRef){k.token,k.index};}
#endif
