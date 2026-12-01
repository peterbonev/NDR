#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/ndr_flow_pool.h"
static HfxSessionKey key(unsigned i){HfxSessionKey k={0};k.ipver=4;k.ip[0][0]=10;k.ip[1][0]=20;k.port[0]=(uint16_t)i;k.port[1]=443;return k;}
static uint64_t hash(HfxSessionKey k){uint64_t h=(UINT64_C(14695981039346656037)^k.ipver)*UINT64_C(1099511628211);for(unsigned i=0;i<2;i++){for(unsigned j=0;j<16;j++)h=(h^k.ip[i][j])*UINT64_C(1099511628211);h=(h^(k.port[i]>>8))*UINT64_C(1099511628211);h=(h^(k.port[i]&255u))*UINT64_C(1099511628211);}return (h^6u)*UINT64_C(1099511628211);}
int main(void){
    HfxFlow *p=calloc(HFX_L7_FLOWS,sizeof *p);assert(p);uint64_t next=0;
    unsigned legacy[HFX_FLOW_BUCKETS]={0},old_full=0,new_full=0;
    for(unsigned i=0;i<8192;i++){
        HfxSessionKey k=key(i);uint64_t h=hash(k);size_t b=h%HFX_FLOW_BUCKETS;
        if(legacy[b]==HFX_FLOW_WAYS)old_full++;else legacy[b]++;
        HfxFlowResult r=hfx_flow_put(p,&next,&k,6,h,0,1,100);
        assert(r==HFX_FLOW_NEW||r==HFX_FLOW_FULL);if(r==HFX_FLOW_FULL)new_full++;
    }
    assert(next+new_full==8192);assert(new_full<old_full);
    uint64_t sum=0;unsigned used=0;for(unsigned i=0;i<HFX_L7_FLOWS;i++)if(p[i].used){used++;sum+=p[i].packets[0];assert(p[i].bytes[0]==100*p[i].packets[0]);}
    assert(used==next&&sum==next);
    printf("8192 synthetic distinct flows: legacy overflow=%u new overflow=%u\n",old_full,new_full);
    memset(p,0,HFX_L7_FLOWS*sizeof *p);next=0;
    HfxSessionKey k=key(1);uint64_t h=123;
    assert(hfx_flow_put(p,&next,&k,6,h,0,100,60)==HFX_FLOW_NEW);
    assert(hfx_flow_put(p,&next,&k,6,h,1,101,70)==HFX_FLOW_HIT);
    assert(hfx_flow_put(p,&next,&k,6,h,0,99,80)==HFX_FLOW_LATE);
    assert(next==1);HfxFlow *f=&p[(h%HFX_FLOW_BUCKETS)*HFX_FLOW_WAYS];
    assert(f->packets[0]==2&&f->packets[1]==1&&f->bytes[0]==140&&f->bytes[1]==70&&f->last_ns==101);
    assert(hfx_flow_put(p,&next,&k,6,h,0,101+hfx_flow_idle(6),80)==HFX_FLOW_HIT);
    assert(hfx_flow_put(p,&next,&k,6,h,0,102+2*hfx_flow_idle(6),80)==HFX_FLOW_REUSE);
    assert(next==2&&f->packets[0]==1&&f->packets[1]==0);
    memset(p,0,HFX_L7_FLOWS*sizeof *p);next=0;
    for(unsigned i=0;i<16;i++){k=key(i);assert(hfx_flow_put(p,&next,&k,6,h,0,1,64)==HFX_FLOW_NEW);}
    k=key(15);assert(hfx_flow_put(p,&next,&k,6,h,1,2,70)==HFX_FLOW_HIT);assert(next==16);
    k=key(99);assert(hfx_flow_put(p,&next,&k,1,h,0,UINT64_C(20000000000),64)==HFX_FLOW_FULL);assert(next==16);
    assert(hfx_flow_put(p,&next,&k,1,h,0,UINT64_C(130000000000),64)==HFX_FLOW_REUSE);assert(next==17);
    memset(p,0,HFX_L7_FLOWS*sizeof *p);next=0;
    for(unsigned i=0;i<16;i++){k=key(i);assert(hfx_flow_put(p,&next,&k,1,h,0,1,64)==HFX_FLOW_NEW);}
    k=key(99);assert(hfx_flow_put(p,&next,&k,6,h,0,UINT64_C(20000000000),64)==HFX_FLOW_REUSE);
    next=UINT64_MAX;k=key(100);assert(hfx_flow_put(p,&next,&k,6,h,0,UINT64_C(200000000000),64)==HFX_FLOW_FULL);
    free(p);puts("flow-pool invariants PASS");return 0;
}
