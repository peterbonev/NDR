#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "ndr_vlan.h"
#include "ndr_wire.h"
#include "packet_record.h"
typedef struct { HfxVlanAux tag; bool valid; } HfxVlanRx;
#include "direct_l2.h"
#include "direct_core.h"
static void hex(const uint8_t *p,size_t n){for(size_t i=0;i<n;i++)printf("%02x",p[i]);}
int main(void){
    uint8_t hdr[4],f[256],saved[256];unsigned count=0;
    for(;;){
        size_t got=fread(hdr,1,sizeof hdr,stdin);if(!got){assert(!ferror(stdin));break;}assert(got==sizeof hdr);
        unsigned dlt=(unsigned)hdr[0]|((unsigned)hdr[1]<<8),n=(unsigned)hdr[2]|((unsigned)hdr[3]<<8);
        assert(n>0&&n<=sizeof f);assert(fread(f,1,n,stdin)==n);memcpy(saved,f,n);
        PacketRecord p={0};assert(direct_core(f,n,dlt,&p,NULL));assert(p.vlan_status==HFX_VLAN_OK&&p.have_ports&&!p.fragment);
        assert(!memcmp(f,saved,n));assert(p.vlan.count==p.vlan_domain.count);
        printf("%u %u %u %u %u %u ",p.ip_version,p.protocol,p.sport,p.dport,p.tcp_flags,p.vlan.count);
        hex(p.src,p.ip_version==4?4:16);putchar(' ');hex(p.dst,p.ip_version==4?4:16);
        for(unsigned j=0;j<p.vlan.count;j++){assert(!p.vlan.tag[j].auxiliary);printf(" %04x:%04x:%u",p.vlan.tag[j].tpid,p.vlan.tag[j].tci,p.vlan_domain.vid[j]);assert(p.vlan_domain.tpid[j]==p.vlan.tag[j].tpid);}
        putchar('\n');count++;
    }
    fprintf(stderr,"PASS native decoder: %u records; immutable frame bytes\n",count);return 0;
}
