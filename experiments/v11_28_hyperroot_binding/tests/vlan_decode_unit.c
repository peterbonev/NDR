/* Exercise the exact decoder, not a second implementation. Full build includes
 * the engine translation unit. Extract-only mode is component evidence only. */
#ifdef HFX_VLAN_EXTRACT_ONLY
#include "../src/ndr_vlan.h"
#include <string.h>
typedef struct { HfxVlanAux tag; bool valid; } HfxVlanRx;
typedef struct {
    uint8_t ip_version,protocol;
    HfxVlanStack vlan;
    HfxVlanDomain vlan_domain;
    HfxVlanStatus vlan_status;
    uint8_t src[16],dst[16];
    uint16_t sport,dport;
    uint8_t have_ports,tcp_flags,fragment;
} PacketRecord;
static uint16_t be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|(uint16_t)p[1]);}
#include "../src/decode_extract.h"
#else
#define main ndr_engine_main
#include "../src/ndr_live_pools.c"
#undef main
#endif
#include <assert.h>
#include <stdio.h>
static void zero_identity(const PacketRecord *p){
    uint8_t z[16]={0};
    assert(!p->ip_version&&!p->protocol&&!p->sport&&!p->dport&&!p->have_ports&&!p->tcp_flags&&!p->fragment);
    assert(!memcmp(p->src,z,16)&&!memcmp(p->dst,z,16));
}
int main(void){
    uint8_t f[82]={0},saved[82];
    f[12]=0x81;f[15]=100;f[16]=0x86;f[17]=0xdd;
    f[18]=0x60;f[23]=24;f[25]=64;f[26]=0x20;f[42]=0x30;
    unsigned checked=0;
    const uint8_t ext[]={0,43,60,44,51};
    for(size_t i=0;i<sizeof ext;i++){
        f[24]=ext[i];f[58]=17;f[59]=0;
        memcpy(saved,f,sizeof f);
        for(size_t n=58;n<66;n++){
            PacketRecord core={0},p={0};
            assert(!decode_vlan_core(f,n,1,&core,NULL));
            assert(core.ip_version==6); /* reproduce the original partial identity */
            assert(!decode(f,n,1,&p));zero_identity(&p);
            assert(p.vlan_status==HFX_VLAN_OK&&p.vlan.count==1&&p.vlan_domain.vid[0]==100);
            assert(!memcmp(f,saved,sizeof f));checked++;
        }
        PacketRecord p={0};assert(decode(f,sizeof f,1,&p));assert(p.ip_version==6&&p.protocol==17&&p.have_ports);
    }
    /* Invalid extension length, EtherType/version mismatch, non-IP and
     * rejected auxiliary observation must not yield endpoints. */
    f[24]=0;f[59]=255;PacketRecord p={0};assert(!decode(f,sizeof f,1,&p));zero_identity(&p);
    f[59]=0;f[16]=8;f[17]=0;p=(PacketRecord){0};assert(!decode(f,sizeof f,1,&p));zero_identity(&p);
    f[16]=8;f[17]=6;p=(PacketRecord){0};assert(!decode(f,sizeof f,1,&p));zero_identity(&p);assert(p.vlan_status==HFX_VLAN_NON_IP);
    HfxVlanRx rx={0};p=(PacketRecord){0};assert(!decode_vlan(f,sizeof f,1,&p,&rx));zero_identity(&p);assert(p.vlan_status==HFX_VLAN_AUX_UNKNOWN);
    printf("PASS decoder: %u partial IPv6 extension failures quarantined, 5 valid extensions, mismatch/non-IP/auxiliary guards\n",checked);
    return 0;
}
