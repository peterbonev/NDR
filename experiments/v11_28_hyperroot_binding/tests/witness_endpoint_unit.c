#include "../src/ndr_incident_witness.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    const uint8_t sha[32]={1},nonce[16]={2};HfxWitnessBank b;HfxWitnessSnapshot s;uint64_t id1,id2;
    HfxWitnessEndpoint a={.ip_version=4,.protocol=6,.kind=1,.ip={10,0,0,1},.port=1234};
    HfxWitnessEndpoint z=a;z.ip[3]=2;
    assert(hfx_w_init(&b,1,2,sha,nonce));
    assert(hfx_w_open_bound(&b,0,2,1,1,100,&a,&id1));
    assert(hfx_w_read_active(&b,0,2,1,1,sha,nonce,&s)&&s.endpoint.ip[3]==1&&s.close_reason==0);
    assert(hfx_w_observe(&b,0,2,1,1,110));assert(hfx_w_close_reason(&b,0,2,1,1,HFX_W_QUIET));
    assert(hfx_w_open_bound(&b,0,2,2,1,200,&z,&id2));assert(hfx_w_close_reason(&b,0,2,2,1,HFX_W_EOF));
    assert(hfx_w_read(&b,id1,0,2,1,1,sha,nonce,HFX_W_CLOSED,&s)&&s.endpoint.ip[3]==1&&s.endpoint.port==1234&&s.close_reason==HFX_W_QUIET&&s.last_ns==110);
    assert(hfx_w_read(&b,id2,0,2,2,1,sha,nonce,HFX_W_CLOSED,&s)&&s.endpoint.ip[3]==2&&s.close_reason==HFX_W_EOF&&s.last_ns==200);
    hfx_w_destroy(&b);puts("PASS immutable endpoint across recycled target, quiet versus EOF closure");return 0;
}
