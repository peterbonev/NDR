#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../src/ndr_udp_checksum.h"
typedef struct {uint8_t b[65535];uint32_t size,fail_at;} Fixture;
static bool read_fixture(const void *ctx,uint32_t off,uint32_t n,uint8_t *out){
    const Fixture *f=ctx;
    if(off>f->size||n>f->size-off|| (f->fail_at>=off&&f->fail_at-off<n))return false;
    memcpy(out,f->b+off,n);return true;
}
/* Independent bytewise checksum oracle; every byte contributes by parity. */
static uint16_t oracle(const Fixture *f,uint8_t ver,const uint8_t *src,const uint8_t *dst){
    uint64_t s=17u+f->size;unsigned n=ver==4?4u:16u;
    for(unsigned i=0;i<n;i++)s+=((uint64_t)src[i]+dst[i])*(i%2?1u:256u);
    for(uint32_t i=0;i<f->size;i++)s+=(uint64_t)f->b[i]*(i%2?1u:256u);
    s=s%65535u;uint16_t c=(uint16_t)(65535u-s);return c?c:65535u;
}
int main(void){
    static Fixture f;uint8_t src[16]={0x20,1,2,3},dst[16]={0x20,1,4,5};
    src[15]=1;dst[15]=2;HfxUdpDatagram u;unsigned cases=0;
    const uint32_t lengths[]={8,9,10,511,512,513,519,1023,1024,1025,4096,65534,65535};
    for(unsigned ver=4;ver<=6;ver+=2)for(unsigned j=0;j<sizeof lengths/sizeof lengths[0];j++){
        f.size=lengths[j];f.fail_at=UINT32_MAX;
        for(uint32_t i=0;i<f.size;i++)f.b[i]=(uint8_t)(i*29u+j*7u);
        f.b[4]=(uint8_t)(f.size>>8);f.b[5]=(uint8_t)f.size;f.b[6]=f.b[7]=0;
        uint16_t c=oracle(&f,(uint8_t)ver,src,dst);f.b[6]=(uint8_t)(c>>8);f.b[7]=(uint8_t)c;
        assert(hfx_udp_checksum(&f,read_fixture,(uint8_t)ver,src,dst,f.size,&u)==HFX_UDP_CSUM_VALID);cases++;
        assert(u.payload_bytes==f.size-8u);
        f.b[0]^=1;assert(hfx_udp_checksum(&f,read_fixture,(uint8_t)ver,src,dst,f.size,&u)==HFX_UDP_CSUM_BAD);f.b[0]^=1;cases++;
        f.fail_at=f.size-1;assert(hfx_udp_checksum(&f,read_fixture,(uint8_t)ver,src,dst,f.size,&u)==HFX_UDP_CSUM_READ_HOLD);f.fail_at=UINT32_MAX;cases++;
        f.b[6]=f.b[7]=0;assert(hfx_udp_checksum(&f,read_fixture,(uint8_t)ver,src,dst,f.size,&u)==(ver==4?HFX_UDP_CSUM_ABSENT:HFX_UDP_CSUM_STRUCTURE_HOLD));cases++;
        f.b[5]^=1;assert(hfx_udp_checksum(&f,read_fixture,(uint8_t)ver,src,dst,f.size,&u)==HFX_UDP_CSUM_STRUCTURE_HOLD);cases++;
    }
    printf("UDP checksum: %u cases PASS\n",cases);return 0;
}
