#include "ndr_strict.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static unsigned checks;
static void be(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void ip4(uint8_t *b,unsigned n,unsigned p){memset(b,0,256);b[0]=0x45;be(b+2,n);b[9]=(uint8_t)p;b[12]=1;b[16]=2;}
static void ip6(uint8_t *b,unsigned n,unsigned p){memset(b,0,256);b[0]=0x60;be(b+4,n);b[6]=(uint8_t)p;b[8]=1;b[24]=2;}
static void udp(uint8_t *b,unsigned n){be(b,1234);be(b+2,53);be(b+4,n);}
static void tcp(uint8_t *b){be(b,1234);be(b+2,443);b[12]=0x50;b[13]=2;}
static NxResult check(const uint8_t *b,size_t n,size_t cap,size_t wire,unsigned dlt,bool prefix,NxStatus st,NxRoute route,NxStatus extent){
    PacketRecord p;memset(&p,0xa5,sizeof p);p.sequence=123;p.frame_offset=456;
    uint8_t *buf=malloc(n+1);assert(buf);if(n)memcpy(buf+1,b,n);
    NxResult r=nx_decode(buf+1,n,cap,wire,dlt,prefix,NULL,true,&p);
    if(r.status!=st||r.route!=route||(route!=NX_NONE&&r.extent!=extent)){
        fprintf(stderr,"case %u got %d/%d/%d want %d/%d/%d n=%zu cap=%zu wire=%zu\n",checks,r.status,r.route,r.extent,st,route,extent,n,cap,wire);abort();}
    assert(p.sequence==123&&p.frame_offset==456);assert(!memcmp(buf+1,b,n));
    if(route==NX_SESSION||route==NX_HEADERS){assert(p.have_ports&&p.sport==1234&&(p.dport==53||p.dport==443));assert(p.ip_version==4||p.ip_version==6);}
    else{uint8_t zero[16]={0};assert(!p.ip_version&&!p.protocol&&!p.have_ports&&!p.sport&&!p.dport&&!p.tcp_flags&&!p.fragment);assert(!memcmp(p.src,zero,16)&&!memcmp(p.dst,zero,16));}
    free(buf);checks++;return r;
}
#define C(N,CAP,W,S,R,E) check(b,N,CAP,W,101,(N)!=(CAP),S,R,E)
int main(void){uint8_t b[256];
    ip4(b,60,17);udp(b+20,40);
    for(size_t n=0;n<=60;n++)for(size_t cap=n;cap<=60;cap++){
        size_t need=n==0?1:n<20?20:28; NxStatus missing=cap<need?NX_SNAPLEN:NX_PREFIX;
        if(n<28)C(n,cap,60,missing,NX_NONE,NX_OK);else C(n,cap,60,NX_OK,n==60?NX_SESSION:NX_HEADERS,cap<60?NX_SNAPLEN:n<60?NX_PREFIX:NX_OK);
    }
    C(60,60,60,NX_OK,NX_SESSION,NX_OK);C(28,28,40,NX_MALFORMED,NX_NONE,NX_OK);
    check(b,28,60,60,101,false,NX_INPUT,NX_NONE,NX_OK);
    check(b,29,28,60,101,true,NX_INPUT,NX_NONE,NX_OK);
    check(b,28,60,59,101,true,NX_INPUT,NX_NONE,NX_OK);
    for(unsigned u=0;u<65536;u++){udp(b+20,u);C(60,60,60,u<8||u>40?NX_MALFORMED:u<40?NX_LIMIT:NX_OK,u==40?NX_SESSION:NX_NONE,NX_OK);}
    ip4(b,44,17);udp(b+20,64);be(b+6,0x2000);C(44,44,44,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    udp(b+20,7);C(44,44,44,NX_MALFORMED,NX_NONE,NX_OK);
    be(b+6,1);C(44,44,44,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    be(b+6,0x6000);C(44,44,44,NX_MALFORMED,NX_NONE,NX_OK);
    ip4(b,43,17);be(b+6,0x2000);C(43,43,43,NX_MALFORMED,NX_NONE,NX_OK);
    ip4(b,28,6);be(b+6,0x2000);C(28,28,28,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    ip4(b,60,6);tcp(b+20);for(unsigned o=0;o<16;o++){b[32]=(uint8_t)(o<<4);C(60,60,60,o>=5&&o<=10?NX_OK:NX_MALFORMED,o>=5&&o<=10?NX_SESSION:NX_NONE,NX_OK);}
    ip6(b,8,17);udp(b+40,8);C(48,48,48,NX_OK,NX_SESSION,NX_OK);udp(b+40,0);C(48,48,48,NX_MALFORMED,NX_NONE,NX_OK);
    for(unsigned d=0;d<=10;d++){ip6(b,d*8+8,d?60:17);for(unsigned i=0;i<d;i++)b[40+i*8]=(uint8_t)(i+1==d?17:60);udp(b+40+d*8,8);size_t n=48+d*8;C(n,n,n,d<=8?NX_OK:NX_LIMIT,d<=8?NX_SESSION:NX_NONE,NX_OK);}
    for(unsigned a=0;a<256;a++){unsigned len=(a+2)*4;ip6(b,24,51);b[40]=17;b[41]=(uint8_t)a;udp(b+56,8);C(64,64,64,len==16?NX_OK:NX_MALFORMED,len==16?NX_SESSION:NX_NONE,NX_OK);}
    ip6(b,24,51);b[40]=17;b[41]=2;b[42]=1;udp(b+56,8);C(64,64,64,NX_LIMIT,NX_NONE,NX_OK);
    ip6(b,24,44);b[40]=17;be(b+42,1);udp(b+48,40);C(64,64,64,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    be(b+42,8);C(64,64,64,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);be(b+42,0);udp(b+48,16);C(64,64,64,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    ip6(b,16,44);b[40]=44;b[48]=17;C(56,56,56,NX_MALFORMED,NX_NONE,NX_OK);
    ip6(b,0,0);C(40,40,40,NX_LIMIT,NX_NONE,NX_OK);ip6(b,0,59);C(40,40,40,NX_OPAQUE,NX_NONE,NX_OK);
    ip6(b,8,60);b[40]=0;C(48,48,48,NX_MALFORMED,NX_NONE,NX_OK);
    ip6(b,4,58);C(44,44,44,NX_OPAQUE,NX_NONE,NX_OK);
    /* Valid VLAN across L2 plus truncation at each byte. */
    ip4(b,28,17);udp(b+20,8);memmove(b+22,b,28);memset(b,0,22);be(b+12,0x88a8);be(b+14,3);be(b+16,0x8100);be(b+18,5);be(b+20,0x800);
    for(size_t n=0;n<=50;n++)check(b,n,50,50,1,n<50,n<50?NX_PREFIX:NX_OK,n<50?NX_NONE:NX_SESSION,NX_OK);
    for(unsigned a=0;a<256;a++){unsigned len=(a+2)*4;ip4(b,40,51);b[20]=17;b[21]=(uint8_t)a;udp(b+32,8);C(40,40,40,len==12?NX_OK:NX_MALFORMED,len==12?NX_SESSION:NX_NONE,NX_OK);}
    ip4(b,40,51);b[20]=17;b[21]=1;b[22]=1;udp(b+32,8);C(40,40,40,NX_LIMIT,NX_NONE,NX_OK);
    ip4(b,28,51);be(b+6,0x2000);b[20]=17;b[21]=2;C(28,28,28,NX_FRAGMENT,NX_REASSEMBLY,NX_OK);
    /* IPv6 declared end, not captured padding, bounds every extension. */
    ip6(b,8,60);b[40]=17;b[41]=1;C(64,64,64,NX_MALFORMED,NX_NONE,NX_OK);
    ip6(b,24,51);b[40]=17;b[41]=2;udp(b+56,8);
    for(size_t n=40;n<64;n++)C(n,64,64,NX_PREFIX,NX_NONE,NX_OK);
    for(size_t n=40;n<64;n++)C(n,n,64,NX_SNAPLEN,NX_NONE,NX_OK);
    ip6(b,16,44);b[40]=6;be(b+42,1);C(56,56,56,NX_MALFORMED,NX_NONE,NX_OK);
    ip6(b,16,44);b[40]=17;be(b+42,2);udp(b+48,8);C(56,56,56,NX_LIMIT,NX_NONE,NX_OK);
    ip4(b,28,17);udp(b+20,8);C(28,28,60,NX_OK,NX_SESSION,NX_OK); /* link padding outside IP */
    { PacketRecord p={0};HfxVlanAux aux={true,true,0x8100,12};
      memmove(b+14,b,28);memset(b,0,14);be(b+12,0x800);
      NxResult r=nx_decode(b,42,42,42,1,false,&aux,true,&p);
      assert(r.route==NX_SESSION&&p.vlan.count==1&&p.vlan.tag[0].auxiliary&&p.vlan_domain.vid[0]==12);checks++;
      aux.tpid_known=false;r=nx_decode(b,42,42,42,1,false,&aux,true,&p);
      assert(r.status==NX_L2&&r.route==NX_NONE&&!p.have_ports);checks++;
      r=nx_decode(b,42,42,42,1,false,NULL,false,&p);assert(r.status==NX_L2&&!p.have_ports);checks++;
      r=nx_decode(NULL,1,1,1,101,false,NULL,true,&p);assert(r.status==NX_INPUT&&!p.have_ports);checks++;
      r=nx_decode(NULL,0,0,20,101,false,NULL,true,&p);assert(r.status==NX_SNAPLEN&&!p.have_ports);checks++;
      r=nx_decode(b,42,42,42,1,false,NULL,true,NULL);assert(r.status==NX_INPUT);checks++;
    }
    printf("PASS strict protocol oracle: %u cases; immutable bytes; quarantined endpoints\n",checks);return 0;}
