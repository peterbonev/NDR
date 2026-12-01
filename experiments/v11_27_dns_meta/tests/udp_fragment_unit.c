#include <assert.h>
#include <stdio.h>
#include "../src/ndr_udp_fragment.h"
int main(void){
    uint8_t h[8]={0x12,0x34,0,53,0,16,0,0};HfxUdpDatagram v={0};
    assert(hfx_udp_fragment_header(h,16,4,&v));
    assert(v.sport==0x1234&&v.dport==53&&v.payload_bytes==8&&v.checksum==0);
    assert(!hfx_udp_fragment_header(h,16,6,&v));h[7]=1;
    assert(hfx_udp_fragment_header(h,16,6,&v));
    assert(!hfx_udp_fragment_header(h,15,4,&v));assert(!hfx_udp_fragment_header(h,17,4,&v));
    assert(!hfx_udp_fragment_header(h,7,4,&v));assert(!hfx_udp_fragment_header(h,65536,4,&v));
    assert(!hfx_udp_fragment_header(h,16,5,&v));
    h[4]=h[5]=0;assert(!hfx_udp_fragment_header(h,16,6,&v));
    h[4]=h[5]=255;assert(hfx_udp_fragment_header(h,65535,4,&v));assert(v.payload_bytes==65527);
    unsigned n=0;
    for(uint32_t total=1;total<256;total++)for(uint32_t end=0;end<512;end++){
        assert(hfx_fragment_boundary(true,total,end,true)==(end<total));
        assert(hfx_fragment_boundary(true,total,end,false)==(end==total));
        assert(hfx_fragment_boundary(false,total,end,true));assert(hfx_fragment_boundary(false,total,end,false));n+=4;
    }
    printf("UDP structural and final-boundary checks PASS (%u boundary assertions)\n",n);return 0;
}
