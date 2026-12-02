/* Compile against the exact transformed flow/DNS headers in VLAN overlay. */
#include "../src/ndr_flow_pool.h"
#include "../src/ndr_dns_meta.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static HfxVlanDomain domain(unsigned vid){return (HfxVlanDomain){.namespace_id=1,.count=1,.tpid={0x8100},.vid={(uint16_t)vid}};}
int main(void){
    HfxFlow *flows=calloc(HFX_L7_FLOWS,sizeof *flows);assert(flows);uint64_t next=0;
    HfxSessionKey a={.ipver=4,.ip={{10,0,0,1},{10,0,0,2}},.port={50000,443},.domain=domain(100)},b=a,c=a,d=a;
    b.domain=domain(200);c.domain.namespace_id=2;d.domain=(HfxVlanDomain){.namespace_id=1};
    const HfxSessionKey *ks[]={&a,&b,&c,&d};
    /* Force every domain into the SAME hash buckets. Exact equality, not
       collision probability, is the isolation boundary. */
    for(unsigned i=0;i<4;i++)for(unsigned p=0;p<2;p++)assert(hfx_flow_put(flows,&next,ks[i],p?17:6,123,0,1,100)==HFX_FLOW_NEW);
    for(unsigned i=0;i<4;i++)for(unsigned p=0;p<2;p++)assert(hfx_flow_put(flows,&next,ks[i],p?17:6,123,1,2,200)==HFX_FLOW_HIT);
    unsigned seen=0;for(unsigned i=0;i<HFX_L7_FLOWS;i++)if(flows[i].used){assert(flows[i].packets[0]==1&&flows[i].packets[1]==1&&flows[i].bytes[0]==100&&flows[i].bytes[1]==200);seen++;}
    assert(next==8&&seen==8);free(flows);puts("PASS exact transformed flow table: 8 isolated TCP/UDP flows despite forced identical hash buckets");
    HfxDnsTxn *dns=calloc(HFX_DNS_SLOTS,sizeof *dns);assert(dns);HfxDnsStats stats={0};HfxDnsMessage m={.id=42,.type=1,.qclass=1,.name_len=3,.name={1,'a',0}};
    hfx_dns_observe(dns,&stats,&m,0,4,a.ip[0],a.ip[1],50000,53,10,&a.domain);m.response=true;
    hfx_dns_observe(dns,&stats,&m,0,4,a.ip[1],a.ip[0],53,50000,11,&b.domain);assert(stats.unmatched_responses==1&&stats.matched==0);
    hfx_dns_observe(dns,&stats,&m,0,4,a.ip[1],a.ip[0],53,50000,12,&c.domain);assert(stats.unmatched_responses==2&&stats.matched==0);
    m.response=false;hfx_dns_observe(dns,&stats,&m,0,4,a.ip[0],a.ip[1],50000,53,13,&b.domain);m.response=true;
    hfx_dns_observe(dns,&stats,&m,0,4,a.ip[1],a.ip[0],53,50000,14,&b.domain);
    hfx_dns_observe(dns,&stats,&m,0,4,a.ip[1],a.ip[0],53,50000,15,&a.domain);hfx_dns_finish(dns,&stats);
    assert(stats.matched==2&&stats.queries==2&&stats.unmatched_responses==2&&stats.pending_at_end==0);free(dns);
    puts("PASS exact transformed DNS table: cross-VLAN and cross-namespace responses rejected; two same-ID transactions matched within their own domains");return 0;
}
