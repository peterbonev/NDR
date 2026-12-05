#ifndef HFX_NDR_UDP_FRAGMENT_H
#define HFX_NDR_UDP_FRAGMENT_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
/* Structural metadata only; no checksum or application authenticity claim. */
typedef struct {uint16_t sport,dport,length,checksum;uint32_t payload_bytes;} HfxUdpDatagram;
static inline bool hfx_udp_fragment_header(const uint8_t h[8],uint32_t total,uint8_t ipver,HfxUdpDatagram *out){
    if(total<8u||total>65535u||(ipver!=4&&ipver!=6))return false;
    HfxUdpDatagram v={0};
    v.sport=(uint16_t)((unsigned)h[0]*256u+h[1]);v.dport=(uint16_t)((unsigned)h[2]*256u+h[3]);
    v.length=(uint16_t)((unsigned)h[4]*256u+h[5]);v.checksum=(uint16_t)((unsigned)h[6]*256u+h[7]);
    if(v.length!=total||(ipver==6&&!v.checksum))return false;
    v.payload_bytes=total-8u;*out=v;return true;
}
/* Check the known final boundary, including the MF bit on duplicate ranges. */
static inline bool hfx_fragment_boundary(bool have_last,uint32_t total,uint32_t end,bool more){
    if(!have_last)return true;
    return more?end<total:end==total;
}
#endif
