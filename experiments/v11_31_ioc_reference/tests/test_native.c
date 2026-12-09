#include "ioc_filter.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint32_t rng=12345;
static uint32_t next(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
int main(void){
    uint8_t good[16+IOC_ROW_BYTES]={0};memcpy(good,"HFXIOC1\0",8);good[11]=1;good[14]=2;good[15]=51;
    good[16]=1;good[18]=5;good[19]=4;good[20]=192;good[22]=2;good[23]=1;
    good[16+IOC_KEY_BYTES+15]=10;
    ioc_view v; ioc_hits h;
    assert(ioc_open(&v,good,sizeof good));assert(ioc_lookup(&v,good+16,0,&h)==IOC_CANDIDATE);assert(h.n==1);assert(ioc_lookup(&v,good+16,10,&h)==IOC_MISS);
    uint8_t data[sizeof good];unsigned accepted=0;
    for(unsigned i=0;i<50000;i++){
        memcpy(data,good,sizeof data);unsigned pos=next()%sizeof data;data[pos]^=(uint8_t)(1u+(next()%255u));
        size_t length=(i%3)?sizeof data:next()%sizeof data;
        if(ioc_open(&v,data,length)){accepted++;(void)ioc_lookup(&v,good+16,next()%20u,&h);}
    }
    printf("50000 deterministic mutation/truncation trials; %u structurally accepted; ASan/UBSan clean if exit 0\n",accepted);
    return 0;
}
