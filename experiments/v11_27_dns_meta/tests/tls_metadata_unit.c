/* Native sanitizer gate: arbitrary untrusted record bytes, fragmented calls. */
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../src/ndr_tls_meta.h"
int main(void){
    HfxTlsStats s={0};HfxTlsDirection *d=calloc(1,sizeof *d);assert(d);
    uint8_t hs[9]={22,3,3,0,4,0,0,0,0};
    hfx_tls_feed(d,&s,hs,3);hfx_tls_feed(d,&s,hs+3,6);
    assert(s.malformed==1); /* zero-length handshake explicitly rejected */
    for(uint32_t seed=1;seed<4096;seed++){
        memset(d,0,sizeof *d);memset(&s,0,sizeof s);
        uint8_t b[257];uint32_t x=seed;
        for(unsigned j=0;j<sizeof b;j++){
            x=x*UINT32_C(1664525)+UINT32_C(1013904223);
            b[j]=(uint8_t)(x>>24);
        }
        if(seed%4u==0){b[0]=22;b[1]=3;b[2]=3;b[3]=0;b[4]=(uint8_t)((seed%240u)+1u);}
        size_t pos=0;
        while(pos<sizeof b){size_t n=1+(seed%17u);if(n>sizeof b-pos)n=sizeof b-pos;
            hfx_tls_feed(d,&s,b+pos,n);pos+=n;}
        hfx_tls_finish(d,&s);
        assert(s.client_hellos<=1&&s.server_hellos<=1);
    }
    free(d);
    return 0;
}
