#ifndef HFX_NDR_UDP_CHECKSUM_H
#define HFX_NDR_UDP_CHECKSUM_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ndr_udp_fragment.h"
/* Offline wire validation, not proof of authenticity. A bad checksum may be offload. */
typedef bool (*HfxUdpRead)(const void *,uint32_t,uint32_t,uint8_t *);
typedef enum {HFX_UDP_CSUM_VALID,HFX_UDP_CSUM_ABSENT,HFX_UDP_CSUM_BAD,HFX_UDP_CSUM_READ_HOLD,HFX_UDP_CSUM_STRUCTURE_HOLD} HfxUdpChecksum;
static inline uint32_t hfx_udp_sum_words(uint32_t sum,const uint8_t *b,size_t n){
    size_t i=0;
    for(;i+1<n;i+=2)sum+=(uint32_t)b[i]*256u+b[i+1];
    if(i<n)sum+=(uint32_t)b[i]*256u;
    return (sum&65535u)+(sum>>16);
}
static inline HfxUdpChecksum hfx_udp_checksum(const void *ctx,HfxUdpRead read,
        uint8_t ipver,const uint8_t src[16],const uint8_t dst[16],uint32_t total,HfxUdpDatagram *out){
    uint8_t buf[512];HfxUdpDatagram u;
    if(total<8u||total>65535u||(ipver!=4&&ipver!=6))return HFX_UDP_CSUM_STRUCTURE_HOLD;
    if(!read(ctx,0,8,buf))return HFX_UDP_CSUM_READ_HOLD;
    if(!hfx_udp_fragment_header(buf,total,ipver,&u))return HFX_UDP_CSUM_STRUCTURE_HOLD;
    uint32_t sum=0;size_t alen=ipver==4?4u:16u;
    sum=hfx_udp_sum_words(sum,src,alen);sum=hfx_udp_sum_words(sum,dst,alen);
    sum+=17u+total; /* IPv6 upper-layer length high word is zero in this profile. */
    for(uint32_t off=0;off<total;){
        uint32_t n=total-off;if(n>sizeof buf)n=sizeof buf;
        if(!read(ctx,off,n,buf))return HFX_UDP_CSUM_READ_HOLD;
        sum=hfx_udp_sum_words(sum,buf,n);off+=n;
    }
    *out=u;
    if(!u.checksum)return HFX_UDP_CSUM_ABSENT; /* IPv4 only; all bytes were readable. */
    while(sum>>16)sum=(sum&65535u)+(sum>>16);
    return sum==65535u?HFX_UDP_CSUM_VALID:HFX_UDP_CSUM_BAD;
}
#endif
