#include "ndr_wire.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned checks;
extern uint8_t *wire_type_probe;
_Static_assert(_Generic(NDR_WIRE_FIELD(wire_type_probe,NdrEth,type), const uint8_t *: 1, default: 0), "read-only field reference");
#define CHECK(X) do { assert(X); ++checks; } while(0)
static void prefix(size_t need){
    for(size_t align=0;align<16;align++){
        uint8_t *raw=malloc(align+need); assert(raw);
        uint8_t *p=raw+align; memset(p,0xa5,need);
        for(size_t n=0;n<need;n++) CHECK(!ndr_wire_at(p,n,0,need));
        CHECK(ndr_wire_at(p,need,0,need)==p);
        CHECK(!ndr_wire_at(p,need,SIZE_MAX,need));
        CHECK(!ndr_wire_at(p,need,1,SIZE_MAX));
        CHECK(!ndr_wire_at(NULL,need,0,need));
        for(size_t i=0;i<need;i++) CHECK(p[i]==0xa5);
        free(raw);
    }
}
int main(void){
    const size_t sizes[]={sizeof(NdrEth),sizeof(NdrVlan),sizeof(NdrSll),sizeof(NdrSll2),sizeof(NdrIp4),sizeof(NdrIp6),sizeof(NdrIp6Ext),sizeof(NdrIp6Frag),sizeof(NdrAh),sizeof(NdrTcp),sizeof(NdrUdp),sizeof(NdrIcmp),sizeof(NdrArp),sizeof(NdrDns),sizeof(NdrTlsRecord)};
    for(size_t i=0;i<sizeof sizes/sizeof *sizes;i++)prefix(sizes[i]);
    for(size_t a=0;a<16;a++){
        uint8_t raw[96]={0},saved[96]; uint8_t *p=raw+a;
        p[12]=0x81;p[13]=0;p[14]=0xb0;p[15]=0x64;p[16]=0x88;p[17]=0xa8;p[18]=0;p[19]=7;p[20]=8;p[21]=0;
        p[22]=0x45;p[24]=0;p[25]=40;p[31]=6;p[42]=0x12;p[43]=0x34;p[44]=0x01;p[45]=0xbb;p[54]=0x50;p[55]=0x12;
        memcpy(saved,raw,sizeof raw);
        const uint8_t *e=NDR_WIRE_AT(p,62,0,NdrEth),*v=NDR_WIRE_AT(p,62,14,NdrVlan),*w=NDR_WIRE_AT(p,62,18,NdrVlan),*ip=NDR_WIRE_AT(p,62,22,NdrIp4),*tcp=NDR_WIRE_AT(p,62,42,NdrTcp);
        CHECK(e&&v&&w&&ip&&tcp); CHECK(NDR_WIRE_U16(e,NdrEth,type)==0x8100); CHECK(NDR_WIRE_U16(v,NdrVlan,tci)==0xb064); CHECK(NDR_WIRE_U16(v,NdrVlan,type)==0x88a8); CHECK(NDR_WIRE_U16(w,NdrVlan,tci)==7); CHECK(NDR_WIRE_U16(w,NdrVlan,type)==0x0800);
        CHECK(NDR_WIRE_U8(ip,NdrIp4,version_ihl)==0x45); CHECK(NDR_WIRE_U16(ip,NdrIp4,total)==40); CHECK(NDR_WIRE_U8(ip,NdrIp4,protocol)==6);
        CHECK(NDR_WIRE_U16(tcp,NdrTcp,src)==0x1234); CHECK(NDR_WIRE_U16(tcp,NdrTcp,dst)==443); CHECK(NDR_WIRE_U8(tcp,NdrTcp,flags)==0x12); CHECK(ndr_wire_be32(tcp)==0x123401bb); CHECK(!memcmp(raw,saved,sizeof raw));
    }
    printf("PASS wire layouts: %u checks\n",checks); return 0;
}
