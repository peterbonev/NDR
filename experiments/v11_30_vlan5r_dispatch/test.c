#include "baseline_vlan.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef struct { HfxVlanAux tag; bool valid; } HfxVlanRx;
typedef struct { uint8_t ip_version,protocol; HfxVlanStack vlan; HfxVlanDomain vlan_domain; HfxVlanStatus vlan_status; uint8_t src[16],dst[16]; uint16_t sport,dport; uint8_t have_ports,tcp_flags,fragment; } PacketRecord;
static uint16_t be16(const uint8_t *p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
#include "baseline_decode.h"
#include "candidate_l2.h"
#define hfx_vlan_parse candidate_vlan_parse
#define decode_vlan_core candidate_core
#include "candidate_core.h"
#undef decode_vlan_core
#undef hfx_vlan_parse
static bool candidate_decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    bool ok=candidate_core(f,n,dlt,p,rx);
    if(!ok){p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;p->sport=p->dport=0;memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);}
    return ok;
}
#include "fast_l2.h"
#include "fast_core.h"
static bool fast_decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    bool ok=fast_core(f,n,dlt,p,rx);
    if(!ok){p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;p->sport=p->dport=0;memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);}
    return ok;
}
#include "direct_l2.h"
#include "direct_core.h"
static bool direct_decode(const uint8_t *f,size_t n,unsigned dlt,PacketRecord *p,const HfxVlanRx *rx){
    bool ok=direct_core(f,n,dlt,p,rx);
    if(!ok){p->ip_version=p->protocol=p->have_ports=p->tcp_flags=p->fragment=0;p->sport=p->dport=0;memset(p->src,0,sizeof p->src);memset(p->dst,0,sizeof p->dst);}
    return ok;
}
static uint32_t rng=0x5a17u;
static uint32_t rnd(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
static void put16(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static unsigned count,accepted,ports,rejected;
static void check_one(unsigned mode,const uint8_t *f,size_t n,unsigned dlt,const HfxVlanRx *rx){
    PacketRecord a={0},b={0};uint8_t saved[256];assert(n<=sizeof saved);if(n)memcpy(saved,f,n);
    bool x=rx?decode_vlan(f,n,dlt,&a,rx):decode(f,n,dlt,&a),y=mode==2?direct_decode(f,n,dlt,&b,rx):mode==1?fast_decode(f,n,dlt,&b,rx):candidate_decode(f,n,dlt,&b,rx);
    assert(x==y);assert(a.ip_version==b.ip_version&&a.protocol==b.protocol&&a.sport==b.sport&&a.dport==b.dport&&a.have_ports==b.have_ports&&a.tcp_flags==b.tcp_flags&&a.fragment==b.fragment);
    assert(!memcmp(a.src,b.src,16)&&!memcmp(a.dst,b.dst,16));assert(a.vlan_status==b.vlan_status&&a.vlan.count==b.vlan.count&&a.vlan_domain.count==b.vlan_domain.count&&a.vlan_domain.namespace_id==b.vlan_domain.namespace_id);
    for(unsigned i=0;i<HFX_VLAN_MAX;i++){assert(a.vlan.tag[i].tpid==b.vlan.tag[i].tpid&&a.vlan.tag[i].tci==b.vlan.tag[i].tci&&a.vlan.tag[i].auxiliary==b.vlan.tag[i].auxiliary);assert(a.vlan_domain.tpid[i]==b.vlan_domain.tpid[i]&&a.vlan_domain.vid[i]==b.vlan_domain.vid[i]);}
    if(n){assert(!memcmp(f,saved,n));}count++;accepted+=x;rejected+=!x;ports+=a.have_ports!=0;
}
static void check(const uint8_t *f,size_t n,unsigned dlt,const HfxVlanRx *rx){
    check_one(0,f,n,dlt,rx);check_one(1,f,n,dlt,rx);check_one(2,f,n,dlt,rx);
}
static size_t make(uint8_t *f,unsigned dlt,unsigned depth,unsigned ver,unsigned proto,unsigned ext,unsigned variant){
    memset(f,0,256);size_t off=dlt==1?14:dlt==113?16:dlt==276?20:0;
    if(off){size_t t=dlt==1?12:dlt==113?14:0;for(unsigned i=0;i<depth;i++){put16(f+t,i%3==0?0x8100:i%3==1?0x88a8:0x9100);put16(f+off,(variant==5&&i==0)?4095u:0xa000u+i);t=off+2;off+=4;}put16(f+t,ver==4?0x800:0x86dd);}
    uint8_t *ip=f+off;size_t pos;
    if(ver==4){pos=variant==1?24:20;ip[0]=(uint8_t)(0x40+pos/4);ip[9]=(uint8_t)proto;ip[12]=1;ip[16]=2;if(variant==2)put16(ip+6,0x2001);if(variant==3)put16(ip+6,0x2000);}
    else{pos=40;ip[0]=0x60;ip[8]=1;ip[24]=2;ip[6]=(uint8_t)(ext?0:proto);for(unsigned i=0;i<ext;i++){unsigned kind=i%5;static const unsigned types[]={0,43,60,44,51};unsigned next=i+1<ext?types[(i+1)%5]:proto;ip[pos]=(uint8_t)next;ip[pos+1]=0;if(kind==3&&variant==2)put16(ip+pos+2,8);pos+=8;}}
    put16(ip+pos,1234);put16(ip+pos+2,443);ip[pos+12]=variant==4?0x40:variant==1?0x60:0x50;ip[pos+13]=0x12;pos+=proto==6?24:8;
    if(ver==4)put16(ip+2,(unsigned)pos);else put16(ip+4,(unsigned)(pos-40));return off+pos;
}
int main(void){
    const unsigned dlts[]={1,113,276,101,999},protos[]={6,17,1,58,50,59};uint8_t f[256];
    HfxVlanRx aux[]={{{0},true},{{true,true,0x88a8,100},true},{{true,false,0,7},true},{{true,true,0x8100,4095},true},{{0},false}};
    for(unsigned d=0;d<5;d++)for(unsigned depth=0;depth<=5;depth++)for(unsigned v=4;v<=6;v+=2)for(unsigned p=0;p<6;p++)for(unsigned e=0;e<=(v==6?9:0);e++)for(unsigned k=0;k<6;k++){
        size_t n=make(f,dlts[d],depth,v,protos[p],e,k);
        for(size_t cut=0;cut<=n;cut++){uint8_t *q=malloc(cut+1);assert(q);memcpy(q+1,f,cut);check(q+1,cut,dlts[d],NULL);free(q);}
        for(unsigned a=0;a<5;a++)check(f,n,dlts[d],&aux[a]);
    }
    unsigned structured=count;
    for(unsigned i=0;i<100000;i++){
        unsigned d=dlts[rnd()%5];unsigned depth=rnd()%6;unsigned v=(rnd()&1)?4:6;unsigned p=protos[rnd()%6];unsigned ext=v==6?rnd()%10:0;unsigned variant=rnd()%6;size_t n=make(f,d,depth,v,p,ext,variant);
        for(unsigned j=0;j<4;j++){size_t z=rnd()%n;f[z]^=(uint8_t)rnd();}size_t cut=rnd()%(n+1);uint8_t *q=malloc(cut+1);assert(q);memcpy(q+1,f,cut);check(q+1,cut,d,&aux[rnd()%5]);free(q);
    }
    check(NULL,0,1,NULL);check(NULL,0,101,NULL);
    printf("PASS differential: %u cases (%u structured, 300000 mutated comparisons, 6 null), accepted=%u rejected=%u ports=%u; immutable bytes\n",count,structured,accepted,rejected,ports);
    return 0;
}
