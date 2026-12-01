/* V11.23: same TLS byte stream must produce identical metadata for any split. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "ndr_tls_meta.h"
static size_t hello(uint8_t *b, int kind) {
    size_t i=0;
    b[i++]=(uint8_t)kind; b[i++]=0; b[i++]=0; b[i++]=0;
    b[i++]=3; b[i++]=3; memset(b+i,0,32); i+=32;
    b[i++]=0;
    if(kind==1){b[i++]=0;b[i++]=2;b[i++]=0x13;b[i++]=1;b[i++]=1;b[i++]=0;}
    else{b[i++]=0x13;b[i++]=1;b[i++]=0;}
    b[3]=(uint8_t)(i-4);return i;
}
static size_t record(uint8_t *b,const uint8_t *p,size_t n){
    b[0]=22;b[1]=3;b[2]=3;b[3]=(uint8_t)(n>>8);b[4]=(uint8_t)n;
    memcpy(b+5,p,n);return n+5;
}
static HfxTlsStats run(const uint8_t *b,size_t n,size_t split){
    HfxTlsDirection d={0};HfxTlsStats s={0};
    hfx_tls_feed(&d,&s,b,split);hfx_tls_feed(&d,&s,b+split,n-split);hfx_tls_finish(&d,&s);return s;
}
int main(void){
    unsigned cases=0;
    for(int kind=1;kind<=2;kind++) for(int layout=0;layout<3;layout++){
        uint8_t msg[128]={0},wire[256]={0};size_t h=hello(msg,kind),n=0;
        /* Subsequent handshake bytes are opaque under the first-Hello contract. */
        const uint8_t tail[]={11,0,0,6,1,2,3};
        memcpy(msg+h,tail,sizeof tail);
        if(layout==0)n=record(wire,msg,h+sizeof tail);
        else if(layout==1){n=record(wire,msg,7);n+=record(wire+n,msg+7,h+sizeof tail-7);}
        else{n=record(wire,msg,h);n+=record(wire+n,tail,sizeof tail);}
        for(size_t split=0;split<=n;split++){
            HfxTlsStats s=run(wire,n,split);
            assert(s.client_hellos==(unsigned)(kind==1));assert(s.server_hellos==(unsigned)(kind==2));
            assert(s.malformed==0&&s.partial_hello==0&&s.opaque_handshakes==0);
            assert(s.records==(unsigned)(layout?2:1));cases++;
        }
        /* Also split into individual bytes. */
        HfxTlsDirection d={0};HfxTlsStats s={0};
        for(size_t i=0;i<n;i++)hfx_tls_feed(&d,&s,wire+i,1);
        hfx_tls_finish(&d,&s);assert(s.partial_hello==0&&s.malformed==0);
        assert(s.client_hellos==(unsigned)(kind==1)&&s.server_hellos==(unsigned)(kind==2));cases++;
    }
    printf("TLS segmentation regression: %u cases PASS\n",cases);return 0;
}
