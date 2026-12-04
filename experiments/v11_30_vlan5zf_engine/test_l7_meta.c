#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include "ndr_dns_meta.h"
#ifdef TLS_CORRECTED
#include "ndr_tls_checked.h"
#else
#include "ndr_tls_meta.h"
#endif
static void b16(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static unsigned query(uint8_t *p,bool response,bool uppercase){
    memset(p,0,512);b16(p,0x1234);b16(p+2,response?0x8180:0x0100);b16(p+4,1);b16(p+6,response?1:0);
    const uint8_t name[]={3,'w','w','w',7,'e','x','a','m','p','l','e',3,'c','o','m',0};
    memcpy(p+12,name,sizeof name);if(uppercase)for(unsigned j=0;j<sizeof name;j++)if(p[12+j]>='a'&&p[12+j]<='z')p[12+j]-=32;
    unsigned n=12+sizeof name;b16(p+n,1);b16(p+n+2,1);n+=4;
    if(response){p[n++]=0xc0;p[n++]=12;b16(p+n,1);b16(p+n+2,1);p[n+7]=60;b16(p+n+8,4);n+=10;p[n++]=192;p[n++]=0;p[n++]=2;p[n++]=1;}return n;
}
static uint64_t dns_parse_tests(void){uint8_t q[512],r[512],b[512],copy[512];HfxDnsMessage a,z;uint64_t tests=0;
    unsigned qn=query(q,false,true),rn=query(r,true,false);assert(hfx_dns_parse(q,qn,&a)==HFX_DNS_OK);assert(hfx_dns_parse(r,rn,&z)==HFX_DNS_OK);tests+=2;
    assert(!a.response&&z.response&&a.id==z.id&&a.name_len==z.name_len&&memcmp(a.name,z.name,a.name_len)==0&&z.answers==1);
    for(unsigned i=0;i<qn;i++){assert(hfx_dns_parse(q,i,&a)!=HFX_DNS_OK);tests++;}
    for(unsigned i=0;i<rn;i++){assert(hfx_dns_parse(r,i,&a)!=HFX_DNS_OK);tests++;}
    for(unsigned target=0;target<16384;target++){
        memcpy(b,r,rn);b[qn]=(uint8_t)(0xc0|(target>>8));b[qn+1]=(uint8_t)target;
        HfxDnsParse want=target>=qn||target<12?HFX_DNS_MALFORMED:
            (target==12||target==16||target==24||target==28?HFX_DNS_OK:HFX_DNS_PROFILE_HOLD);
        assert(hfx_dns_parse(b,rn,&a)==want);tests++;
    }
    memcpy(b,q,qn);b[2]|=2;assert(hfx_dns_parse(b,qn,&a)==HFX_DNS_PROFILE_HOLD);tests++;
    memcpy(b,q,qn);b[3]|=64;assert(hfx_dns_parse(b,qn,&a)==HFX_DNS_MALFORMED);tests++;
    memcpy(b,q,qn);b[5]=2;assert(hfx_dns_parse(b,qn,&a)==HFX_DNS_PROFILE_HOLD);tests++;
    memcpy(b,r,rn);b[qn+11]=5;assert(hfx_dns_parse(b,rn,&a)==HFX_DNS_MALFORMED);tests++;
    for(unsigned i=0;i<rn;i++)for(unsigned v=0;v<256;v++){
        memcpy(b,r,rn);b[i]=(uint8_t)v;memcpy(copy,b,rn);
        HfxDnsParse rc=hfx_dns_parse(b,rn,&a);assert(rc>=HFX_DNS_OK&&rc<=HFX_DNS_PROFILE_HOLD);assert(!memcmp(b,copy,rn));
        if(rc==HFX_DNS_OK){assert(a.name_len&&a.name_len<=255);}tests++;
    }
    return tests;
}
static void observe(HfxDnsTxn *p,HfxDnsStats*s,HfxDnsMessage*m,uint64_t scope,uint64_t now,HfxVlanDomain*d){uint8_t a[16]={192,0,2,2},b[16]={198,51,100,2};hfx_dns_observe(p,s,m,scope,4,m->response?b:a,m->response?a:b,m->response?53:40000,m->response?40000:53,now,d);}
static void dns_transactions(void){
    HfxDnsTxn *p=calloc(HFX_DNS_SLOTS,sizeof *p);assert(p);HfxDnsStats s={0};uint8_t q[512],r[512];HfxDnsMessage a,b;unsigned n=query(q,false,true);assert(hfx_dns_parse(q,n,&a)==HFX_DNS_OK);n=query(r,true,false);assert(hfx_dns_parse(r,n,&b)==HFX_DNS_OK);
    HfxVlanDomain d={.namespace_id=1,.count=1,.tpid={0x8100},.vid={1}},other=d;other.vid[0]=2;
    observe(p,&s,&a,1,100,&d);observe(p,&s,&a,1,101,&d);assert(s.repeated_queries==1);
    observe(p,&s,&b,1,102,&other);observe(p,&s,&b,2,102,&d);assert(s.unmatched_responses==2&&s.matched==0);
    observe(p,&s,&b,1,99,&d);assert(s.late_hold==1);observe(p,&s,&b,1,103,&d);assert(s.matched==1);
    observe(p,&s,&b,1,104,&d);assert(s.duplicate_responses==1);observe(p,&s,&a,1,105,&d);assert(s.reuse_hold==1);observe(p,&s,&b,1,106,&d);assert(s.ambiguous_responses==1);
    observe(p,&s,&a,1,HFX_DNS_TTL+101,&d);observe(p,&s,&b,1,HFX_DNS_TTL+102,&d);assert(s.matched==2);
    observe(p,&s,&a,1,200,&other);hfx_dns_finish(p,&s);assert(s.pending_at_end==1);
    observe(p,&s,&b,1,HFX_DNS_TTL+201,&other);assert(s.expired_pending==1&&s.unmatched_responses==3);hfx_dns_finish(p,&s);assert(!s.pending_at_end);
    free(p);puts("PASS DNS exact scope, duplicate, late, ambiguity, expiration");
}
/* TLS synthetic ClientHello builder; no sockets, plaintext export or live data. */
static size_t ext(uint8_t *b,unsigned type,const uint8_t*p,unsigned n){b16(b,type);b16(b+2,n);memcpy(b+4,p,n);return n+4;}
static size_t hello(uint8_t *h,unsigned mode){
    memset(h,0,5000);h[0]=1;size_t p=4;h[p++]=3;h[p++]=3;p+=32;h[p++]=0;b16(h+p,2);p+=2;b16(h+p,0x1301);p+=2;h[p++]=1;h[p++]=0;size_t len=p;p+=2;
    const uint8_t sni[]={0,14,0,0,11,'E','x','a','m','p','l','e','.','C','o','m'};
    const uint8_t alpn[]={0,3,2,'h','2'};const uint8_t ver[]={4,3,4,3,3};
    p+=ext(h+p,0,sni,sizeof sni);p+=ext(h+p,16,alpn,sizeof alpn);
    if(mode==1){uint8_t bad[259]={2,3,4};for(unsigned i=3;i<sizeof bad;i+=2){bad[i]=3;bad[i+1]=3;}p+=ext(h+p,43,bad,sizeof bad);}
    else{p+=ext(h+p,43,ver,sizeof ver);if(mode==2)p+=ext(h+p,43,ver,sizeof ver);}
    b16(h+len,(unsigned)(p-len-2));h[1]=(uint8_t)((p-4)>>16);b16(h+2,(unsigned)p-4);return p;
}
static size_t record(uint8_t *b,unsigned type,const uint8_t *p,size_t n){b[0]=(uint8_t)type;b[1]=3;b[2]=3;b16(b+3,(unsigned)n);memcpy(b+5,p,n);return n+5;}
static void expected_tls(HfxTlsDirection *d,HfxTlsStats *s){assert(!d->bad&&d->parsed_hello&&s->client_hellos==1&&s->sni_present==1&&s->alpn_present==1&&s->version_tls13==1&&d->supported_version==0x0304);}
static uint64_t tls_tests(bool probe){uint8_t h[5000],b[5100],copy[5100];HfxTlsDirection d;HfxTlsStats s;uint64_t checks=0;
    size_t hn=hello(h,1),n=record(b,22,h,hn);d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,n);
    if(probe){printf("supported_versions oversized-vector: accepted=%u malformed=%" PRIu64 " client_hellos=%" PRIu64 "\n",d.parsed_hello&&!d.bad,s.malformed,s.client_hellos);assert(d.parsed_hello&&!d.bad&&s.client_hellos==1);return 1;}
    assert(d.bad&&s.malformed==1&&s.client_hellos==0);checks++;
    hn=hello(h,2);n=record(b,22,h,hn);d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,n);assert(d.bad&&s.malformed==1&&s.client_hellos==0);checks++;
    hn=hello(h,0);n=record(b,22,h,hn);memcpy(copy,b,n);
    for(size_t split=0;split<=n;split++){d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,split);hfx_tls_feed(&d,&s,b+split,n-split);hfx_tls_finish(&d,&s);expected_tls(&d,&s);assert(s.records==1&&!s.partial_hello&&!memcmp(b,copy,n));checks++;}
    for(size_t boundary=1;boundary<hn;boundary++){
        size_t k=record(b,22,h,boundary);k+=record(b+k,22,h+boundary,hn-boundary);
        for(size_t chunk=1;chunk<=k;chunk++){d=(HfxTlsDirection){0};s=(HfxTlsStats){0};for(size_t off=0;off<k;){size_t take=k-off<chunk?k-off:chunk;hfx_tls_feed(&d,&s,b+off,take);off+=take;}hfx_tls_finish(&d,&s);expected_tls(&d,&s);assert(s.records==2&&!s.partial_hello);checks++;}
    }
    n=record(b,22,h,hn);
    for(size_t i=1;i<n;i++){d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,i);hfx_tls_finish(&d,&s);assert(!s.client_hellos&&s.partial_hello==1);checks++;}
    /* A completed Hello plus opaque application bytes, no decryption. */
    d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,n);uint8_t app[3]={1,2,3};n=record(b,23,app,sizeof app);hfx_tls_feed(&d,&s,b,n);expected_tls(&d,&s);assert(s.appdata_records==1&&s.encrypted_bytes==3);checks++;
    /* Oversize remains bounded and is counted as a HOLD. */
    memset(h,0,5000);h[0]=1;h[1]=0;b16(h+2,4097);n=record(b,22,h,4101);d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,n);assert(s.oversized_hello==1&&!s.client_hellos&&!d.bad&&d.hello_used==0);checks++;
    hn=hello(h,0);n=record(b,22,h,hn);memcpy(copy,b,n);
    for(size_t i=0;i<n;i++)for(unsigned x=0;x<256;x++){memcpy(b,copy,n);b[i]=(uint8_t)x;d=(HfxTlsDirection){0};s=(HfxTlsStats){0};hfx_tls_feed(&d,&s,b,n);hfx_tls_finish(&d,&s);assert(d.hello_used<=HFX_TLS_HELLO_LIMIT&&s.client_hellos<=1&&s.malformed<=1);checks++;}
    return checks;
}
int main(int argc,char **argv){(void)argv;if(argc>1){tls_tests(true);return 0;}uint64_t dn=dns_parse_tests();dns_transactions();uint64_t tn=tls_tests(false);printf("PASS DNS parser checks=%" PRIu64 " TLS checks=%" PRIu64 "\n",dn,tn);return 0;}
