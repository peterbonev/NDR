#include "ndr_sort_key.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define N 4096u
#define K 1024u
static uint32_t rng=0x44a5u;
static uint32_t next(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
static void oracle(void){NdrSortKey input[N],heap[K];
    for(unsigned round=0;round<256;round++){
        unsigned n=0,cap=round%K+1;
        for(unsigned i=0;i<N;i++){input[i]=(NdrSortKey){next()%97,i+1,{round+1},i};ndr_key_offer(heap,&n,cap,input[i]);}
        assert(n==cap);qsort(input,N,sizeof *input,ndr_key_cmp);qsort(heap,n,sizeof *heap,ndr_key_cmp);
        for(unsigned i=0;i<n;i++){assert(ndr_key_cmp(&input[i],&heap[i])==0);assert(input[i].index==heap[i].index&&input[i].token.generation==heap[i].token.generation);}
    }
}
static void recycle(void){NdrSlotLease s;assert(ns_init(&s));NdrSlotToken a,b,p;unsigned count=0;NdrSortKey heap[2];
    for(unsigned i=0;i<100000;i++){
        assert(ns_reserve(&s,&a)==NS_OK);assert(ns_publish(&s,a)==NS_OK);assert(ns_pin(&s,&p)==NS_OK);
        NdrSortKey old={i,2u*i+1,p,0};count=0;ndr_key_offer(heap,&count,2,old);assert(ns_unpin(&s,p)==NS_OK);
        assert(ns_claim(&s,a,0)==NS_OK);assert(ns_claim(&s,a,1)==NS_OK);assert(ns_complete(&s,a,0)==NS_OK);assert(ns_complete(&s,a,1)==NS_FINALIZE);assert(ns_recycle(&s,a)==NS_OK);
        assert(ns_reserve(&s,&b)==NS_OK);assert(ns_publish(&s,b)==NS_OK);assert(ns_pin(&s,&p)==NS_OK);
        ndr_key_offer(heap,&count,2,(NdrSortKey){i,2u*i+2,p,0});assert(ns_unpin(&s,p)==NS_OK);qsort(heap,count,sizeof *heap,ndr_key_cmp);
        NdrBatchRef x=ndr_key_ref(heap[0]),y=ndr_key_ref(heap[1]);assert(x.index==y.index&&x.token.generation!=y.token.generation);
        assert(ns_claim(&s,x.token,0)==NS_DENY);assert(ns_claim(&s,y.token,0)==NS_OK);assert(ns_unclaim(&s,y.token,0)==NS_OK);assert(ns_claim(&s,y.token,0)==NS_OK);assert(ns_claim(&s,y.token,1)==NS_OK);assert(ns_complete(&s,y.token,1)==NS_OK);assert(ns_complete(&s,y.token,0)==NS_FINALIZE);assert(ns_recycle(&s,y.token)==NS_OK);
    }
}
int main(void){oracle();recycle();printf("PASS heap oracle: %u offers, 256 rounds; stale-token recycle: 100000 pairs; key=%zu batch_ref=%zu\n",N*256u,sizeof(NdrSortKey),sizeof(NdrBatchRef));return 0;}
