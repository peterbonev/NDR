#include <assert.h>
#include <stdio.h>
#include "../src/ndr_dns_meta.h"
static const uint8_t query[]={0x12,0x34,1,0,0,1,0,0,0,0,0,0,3,'W','w','W',4,'t','e','s','t',0,0,1,0,1};
static const uint8_t answer[]={0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0,3,'w','W','w',4,'T','E','S','T',0,0,1,0,1,0xc0,12,0,1,0,1,0,0,0,1,0,4,192,0,2,1};
static HfxDnsTxn pool[HFX_DNS_SLOTS];
static void observe(HfxDnsStats *s,HfxDnsMessage *m,uint64_t srcid,uint64_t t){
    uint8_t a[16]={192,0,2,1},b[16]={192,0,2,2};
    hfx_dns_observe(pool,s,m,srcid,4,m->response?b:a,m->response?a:b,m->response?53:40000,m->response?40000:53,t);
}
int main(void){
    HfxDnsMessage q,r,m;assert(hfx_dns_parse(query,sizeof query,&q)==HFX_DNS_OK);
    assert(hfx_dns_parse(answer,sizeof answer,&r)==HFX_DNS_OK);assert(!q.response&&r.response&&r.answers==1);
    assert(q.name_len==r.name_len&&!memcmp(q.name,r.name,q.name_len));
    for(size_t i=0;i<sizeof answer;i++)assert(hfx_dns_parse(answer,i,&m)!=HFX_DNS_OK);
    uint8_t b[sizeof answer+1];memcpy(b,answer,sizeof answer);b[sizeof answer]=0;
    assert(hfx_dns_parse(b,sizeof b,&m)==HFX_DNS_MALFORMED);
    b[27]=26;assert(hfx_dns_parse(b,sizeof answer,&m)==HFX_DNS_MALFORMED);
    b[27]=13;assert(hfx_dns_parse(b,sizeof answer,&m)==HFX_DNS_PROFILE_HOLD);
    memcpy(b,answer,sizeof answer);b[2]|=2;assert(hfx_dns_parse(b,sizeof answer,&m)==HFX_DNS_PROFILE_HOLD);
    HfxDnsStats s={0};observe(&s,&r,1,1);assert(s.unmatched_responses==1);
    observe(&s,&q,1,2);observe(&s,&q,1,3);assert(s.repeated_queries==1);
    observe(&s,&r,2,4);assert(s.unmatched_responses==2);
    m=r;m.name[1]='x';observe(&s,&m,1,4);assert(s.unmatched_responses==3);
    m=r;m.type=28;observe(&s,&m,1,4);assert(s.unmatched_responses==4);
    observe(&s,&r,1,1);assert(s.late_hold==1);
    observe(&s,&r,1,4);observe(&s,&r,1,5);assert(s.matched==1&&s.duplicate_responses==1);
    observe(&s,&q,1,6);observe(&s,&r,1,7);assert(s.reuse_hold==1&&s.ambiguous_responses==1);
    observe(&s,&q,1,HFX_DNS_TTL+3);hfx_dns_finish(pool,&s);assert(s.pending_at_end==1);
    observe(&s,&q,1,2*HFX_DNS_TTL+4);assert(s.expired_pending==1);
    memset(pool,0,sizeof pool);memset(&s,0,sizeof s);
    for(unsigned i=0;i<2000;i++){q.id=(uint16_t)i;observe(&s,&q,1,1);}
    hfx_dns_finish(pool,&s);assert(s.capacity_hold>0&&s.capacity_hold+s.pending_at_end==2000);
    unsigned fuzz=0;uint32_t seed=1;
    for(unsigned k=0;k<20000;k++){
        uint8_t x[256];size_t n=k%sizeof x;
        for(size_t j=0;j<n;j++){seed=seed*1664525u+1013904223u;x[j]=(uint8_t)(seed>>24);}
        if(n>=12){x[2]&=0x87;x[4]=0;x[5]=1;memset(x+6,0,6);}
        if(hfx_dns_parse(x,n,&m)==HFX_DNS_OK)assert(m.name_len>0&&m.name_len<=255u);
        fuzz++;
    }
    printf("DNS parser/correlation assertions PASS; %u deterministic malformed-input probes; capacity holds=%llu pending=%llu\n",fuzz,(unsigned long long)s.capacity_hold,(unsigned long long)s.pending_at_end);
    return 0;
}
