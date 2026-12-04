#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <inttypes.h>
#include "binding.h"
#include "ndr_tcp_http.h"
#define NS UINT64_C(1000000000)
static const uint8_t A[16]={192,0,2,1},B[16]={198,51,100,2};
static void b16(uint8_t*p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void b32(uint8_t*p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static HfxVlanDomain domain(unsigned vid){return (HfxVlanDomain){.namespace_id=9,.count=1,.tpid={0x8100},.vid={(uint16_t)vid}};}
/* Build bounded offline Ethernet/VLAN fixtures. No sockets or transmission. */
static size_t ipv4(uint8_t*b,unsigned vid,unsigned proto,unsigned id,unsigned off,bool more,bool reverse,const uint8_t*p,size_t n){
    memset(b,0,512);b16(b+12,0x8100);b16(b+14,vid);b16(b+16,0x0800);b[18]=0x45;b16(b+20,20+n);b16(b+22,id);b16(b+24,(off/8)|(more?0x2000:0));b[26]=64;b[27]=(uint8_t)proto;
    memcpy(b+30,reverse?B:A,4);memcpy(b+34,reverse?A:B,4);memcpy(b+38,p,n);return 38+n;
}
static const uint8_t V6A[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},V6B[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2};
static size_t ipv6(uint8_t*b,unsigned vid,unsigned proto,unsigned id,unsigned off,bool more,bool reverse,const uint8_t*p,size_t n){
    memset(b,0,512);b16(b+12,0x8100);b16(b+14,vid);b16(b+16,0x86dd);b[18]=0x60;b16(b+22,8+n);b[24]=44;b[25]=64;memcpy(b+26,reverse?V6B:V6A,16);memcpy(b+42,reverse?V6A:V6B,16);b[58]=(uint8_t)proto;b16(b+60,off|(more?1:0));b32(b+62,id);memcpy(b+66,p,n);return 66+n;
}
typedef struct{HfxL7Engine e;HfxFramePool pool;FILE*f;bool mem;uint64_t stamp,frames;} Run;
static void start(Run*r,bool mem){memset(r,0,sizeof *r);assert(hfx_l7_init(&r->e));r->mem=mem;r->stamp=NS;if(mem){assert(hfx_fp_init(&r->pool,64));hfx_fp_active=&r->pool;}else{r->f=tmpfile();assert(r->f);}}
static void finish(Run*r){hfx_ip_frag_finish(&r->e);hfx_l7_stream_finish(&r->e);hfx_l7_destroy(&r->e);if(r->mem){assert(atomic_load(&r->pool.live_blocks)==0);assert(atomic_load(&r->pool.free_count)==64);assert(!atomic_load(&r->pool.read_fail));hfx_fp_destroy(&r->pool);hfx_fp_active=NULL;}else assert(!fclose(r->f));}
/* Each record is decoded once at ingress; fragments are held by current
 * admission policy and exercised separately only at the component boundary. */
static void submit(Run*r,uint8_t*b,size_t n,unsigned vid,bool frag,bool dns){
    HfxVlanDomain d=domain(vid);uint8_t copy[512],back[512];memcpy(copy,b,n);PacketRecord p={0};NdrSlotToken t={1};NzVerdict v=nb_full(t,&p,b,n,n,n,1,d.namespace_id);
    if(frag){assert(v.result.status==NX_FRAGMENT&&!nb_l7(&v,t));assert(nz_allows(&v,t,NY_FRAGMENT_HOLD));}else assert(nb_l7(&v,t));
    assert(hfx_vlan_equal(&p.vlan_domain,&d));uint64_t ref;int fd;
    if(r->mem){fd=HFX_FP_VFD;ref=hfx_fp_store(&r->pool,b,(uint32_t)n);assert(ref);}else{fd=fileno(r->f);off_t pos=ftello(r->f);assert(pos>=0);ref=(uint64_t)pos;assert(fwrite(b,1,n,r->f)==n&&!fflush(r->f));}
    if(frag)hfx_ip_frag_observe(&r->e,fd,ref,(uint32_t)n,1,r->stamp++,d.namespace_id,&d);
    else{hfx_l7_flow(&r->e,p.ip_version,p.protocol,p.src,p.sport,p.dst,p.dport,r->stamp,(uint32_t)n,&d);if(dns)hfx_l7_udp_dns(&r->e,fd,ref,(uint32_t)n,1,r->stamp++,d.namespace_id,&d);else hfx_l7_packet(&r->e,fd,ref,(uint32_t)n,1,r->stamp++,false,d.namespace_id,&d);}
    assert(hfx_ref_pread(fd,back,n,(off_t)ref)==(ssize_t)n&&!memcmp(back,copy,n)&&!memcmp(b,copy,n));if(r->mem)assert(hfx_fp_drop(&r->pool,ref));r->frames++;
}
static void tcp(Run*r,unsigned vid,bool rev,uint32_t seq,unsigned flags,const void*data,size_t n){uint8_t b[512],p[400]={0};b16(p,rev?80:40000);b16(p+2,rev?40000:80);b32(p+4,seq);p[12]=0x50;p[13]=(uint8_t)flags;b16(p+14,4096);if(n)memcpy(p+20,data,n);size_t l=ipv4(b,vid,6,1,0,false,rev,p,20+n);submit(r,b,l,vid,false,false);}
static void http_test(bool mem){Run r;start(&r,mem);const char q[]="GET /sample HTTP/1.1\r\nHost: example.test\r\n\r\n";const char a[]="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";size_t qn=strlen(q),an=strlen(a);
    tcp(&r,1,false,100,2,NULL,0);tcp(&r,1,true,500,18,NULL,0);
    tcp(&r,1,false,121,24,q+20,qn-20);assert(r.e.stats.requests==0);tcp(&r,1,false,121,24,q+20,qn-20);assert(r.e.stats.retrans==1);tcp(&r,1,false,101,24,q,20);assert(r.e.stats.requests==1&&r.e.stats.stream_gaps==1);
    tcp(&r,1,true,501,24,a,17);tcp(&r,1,true,518,24,a+17,an-17);assert(r.e.stats.responses==1&&r.e.stats.paired==1&&r.e.stats.bodies_bytes==3&&r.e.stats.chunked==1);
    tcp(&r,1,false,101+(uint32_t)qn,17,NULL,0);tcp(&r,1,true,501+(uint32_t)an,17,NULL,0);assert(r.e.stats.sessions_closed==1);
    tcp(&r,2,false,100,2,NULL,0);tcp(&r,2,false,101,24,q,qn);assert(r.e.stats.requests==2&&r.e.stats.sessions_created==2&&r.e.event_used==3);
    assert(r.e.events[0].domain.vid[0]==1&&r.e.events[1].body_bytes==3&&r.e.events[2].domain.vid[0]==2);assert(r.e.stats.flow_input_packets==r.frames&&r.e.stats.flow_accounted_packets==r.frames);
    hfx_l7_attack_gap(&r.e,4,A,40000,B,80,&r.e.events[2].domain);assert(r.e.stats.attack_gaps==1);hfx_l7_reference_gap(&r.e,4,A,40000,B,80,false,&r.e.events[2].domain);assert(r.e.stats.reference_gaps==1);
    printf("PASS HTTP reference=%s frames=%" PRIu64 " request=2 response=1 pair=1 body=3\n",mem?"pool":"file",r.frames);finish(&r);
}
static size_t dns_datagram(uint8_t*p,unsigned ver,bool response){memset(p,0,128);b16(p,response?53:40000);b16(p+2,response?40000:53);uint8_t*q=p+8;b16(q,0x1234);b16(q+2,response?0x8180:0x0100);b16(q+4,1);const uint8_t name[]={1,'x',4,'t','e','s','t',0};memcpy(q+12,name,sizeof name);b16(q+20,1);b16(q+22,1);size_t n=32;b16(p+4,n);const uint8_t *src=ver==4?(response?B:A):(response?V6B:V6A),*dst=ver==4?(response?A:B):(response?V6A:V6B);uint64_t sum=17+n;unsigned al=ver==4?4:16;for(unsigned i=0;i<al;i+=2)sum+=256u*src[i]+src[i+1]+256u*dst[i]+dst[i+1];for(unsigned i=0;i<n;i+=2)sum+=256u*p[i]+p[i+1];while(sum>>16)sum=(sum&65535)+(sum>>16);uint16_t c=(uint16_t)~sum;b16(p+6,c?c:65535);return n;}
static void frag(Run*r,unsigned ver,unsigned vid,unsigned id,unsigned off,bool more,bool reverse,const uint8_t*p,size_t n){uint8_t b[512];size_t k=ver==4?ipv4(b,vid,17,id,off,more,reverse,p,n):ipv6(b,vid,17,id,off,more,reverse,p,n);submit(r,b,k,vid,true,true);}
static void fragmented(bool mem,unsigned ver){Run r;start(&r,mem);uint8_t q[128],a[128];size_t qn=dns_datagram(q,ver,false),an=dns_datagram(a,ver,true);assert(qn==32&&an==32);
    frag(&r,ver,1,1,16,false,false,q+16,16);frag(&r,ver,1,1,16,false,false,q+16,16);assert(!r.e.stats.udp_frag_completed);frag(&r,ver,1,1,0,true,false,q,16);assert(r.e.stats.udp_frag_completed==1&&r.e.stats.udp_frag_checksum_valid==1&&r.e.stats.dns.queries==1);
    frag(&r,ver,1,2,0,true,true,a,16);frag(&r,ver,2,2,16,false,true,a+16,16);assert(!r.e.stats.dns.matched);frag(&r,ver,1,2,16,false,true,a+16,16);assert(r.e.stats.dns.matched==1&&r.e.stats.udp_frag_completed==2);
    frag(&r,ver,1,3,0,true,false,q,16);frag(&r,ver,1,3,8,true,false,q+8,16);assert(r.e.stats.frag_conflicts==1);frag(&r,ver,1,3,16,false,false,q+16,16);assert(r.e.stats.udp_frag_completed==2);
    if(ver==4){uint8_t b[512];size_t n=ipv4(b,1,17,4,0,false,false,q,qn);submit(&r,b,n,1,false,true);assert(r.e.stats.dns.reuse_hold==1);}
    printf("PASS fragments IPv%u reference=%s frames=%" PRIu64 " completed=2 match=1 conflict=1\n",ver,mem?"pool":"file",r.frames);finish(&r);
}
static void expiry(bool mem,bool baseline){Run r;start(&r,mem);uint8_t q[128];assert(dns_datagram(q,4,false)==32);frag(&r,4,1,8,0,true,false,q,16);r.stamp+=31*NS;frag(&r,4,1,8,16,false,false,q+16,16);
    printf("fragment gap over TTL: reference=%s completed=%" PRIu64 " expired=%" PRIu64 "\n",mem?"pool":"file",r.e.stats.udp_frag_completed,r.e.stats.frag_incomplete);
    if(baseline)assert(r.e.stats.udp_frag_completed==1);else{assert(r.e.stats.udp_frag_completed==0&&r.e.stats.frag_incomplete==1);frag(&r,4,1,8,0,true,false,q,16);assert(r.e.stats.udp_frag_completed==1);}finish(&r);
}
static void tls_runtime(bool mem){Run r;start(&r,mem);uint8_t h[100]={0},b[120]={0};size_t p=4;h[0]=1;h[p++]=3;h[p++]=3;p+=32;h[p++]=0;b16(h+p,2);p+=2;b16(h+p,0x1301);p+=2;h[p++]=1;h[p++]=0;
    b16(h+p,7);p+=2;b16(h+p,43);b16(h+p+2,3);h[p+4]=2;h[p+5]=3;h[p+6]=4;p+=7;b16(h+2,p-4);
    b[0]=22;b[1]=3;b[2]=3;b16(b+3,p);memcpy(b+5,h,p);size_t n=p+5;
    tcp(&r,1,false,100,2,NULL,0);tcp(&r,1,false,101,24,b,7);tcp(&r,1,false,108,24,b+7,n-7);
    assert(r.e.stats.tls.client_hellos==1&&r.e.stats.tls.version_tls13==1&&r.e.stats.tls.malformed==0&&r.e.stats.requests==0);
    printf("PASS TLS stream reference=%s frames=%" PRIu64 " client_hello=1 version13=1\n",mem?"pool":"file",r.frames);finish(&r);
}
static void fragmented_tcp(bool mem,unsigned ver){Run r;start(&r,mem);uint8_t p[128]={0},b[512];const char q[]="GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n";size_t n=20+strlen(q);b16(p,40000);b16(p+2,80);b32(p+4,100);p[12]=0x50;p[13]=2;b16(p+14,4096);memcpy(p+20,q,strlen(q));
    unsigned split=ver==4?16u:24u;size_t k=ver==4?ipv4(b,1,6,9,split,false,false,p+split,n-split):ipv6(b,1,6,9,split,false,false,p+split,n-split);submit(&r,b,k,1,true,false);assert(!r.e.stats.requests);
    k=ver==4?ipv4(b,1,6,9,0,true,false,p,split):ipv6(b,1,6,9,0,true,false,p,split);submit(&r,b,k,1,true,false);assert(r.e.stats.frag_completed==1&&r.e.stats.requests==1&&r.e.stats.tcp_packets==1&&r.e.stats.sessions_created==1);
    printf("PASS fragmented TCP IPv%u reference=%s frames=%" PRIu64 " request=1\n",ver,mem?"pool":"file",r.frames);finish(&r);
}
int main(int argc,char**argv){(void)argv;for(unsigned mem=0;mem<2;mem++){if(argc>1)expiry(mem,true);else{http_test(mem);tls_runtime(mem);fragmented_tcp(mem,4);fragmented_tcp(mem,6);fragmented(mem,4);fragmented(mem,6);expiry(mem,false);}}return 0;}
