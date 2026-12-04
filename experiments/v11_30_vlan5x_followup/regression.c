#include "ndr_strict.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static void be16(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static unsigned failures,checks;
static void verify(const uint8_t *b,size_t n,size_t cap,size_t wire,unsigned dlt,const HfxVlanAux *aux,NxStatus st,NxRoute route,NxStatus ext){
    uint8_t *f=malloc(n+1);assert(f);memcpy(f+1,b,n);
    PacketRecord p;memset(&p,0xa5,sizeof p);p.sequence=123;
    NxResult r=nx_decode(f+1,n,cap,wire,dlt,n<cap,aux,true,&p);
    const uint8_t zero[16]={0};
    assert(!memcmp(f+1,b,n)&&p.sequence==123);
    assert(!p.have_ports&&!p.ip_version&&!p.protocol&&!p.sport&&!p.dport&&!p.tcp_flags&&!p.fragment);
    assert(!memcmp(p.src,zero,16)&&!memcmp(p.dst,zero,16));
    checks++;
    if(r.status!=st||r.route!=route||(route==NX_REASSEMBLY&&r.extent!=ext))failures++;
    free(f);
}
int main(void){
    const unsigned dlts[]={1,113,276,101};
    for(unsigned d=0;d<4;d++)for(unsigned depth=0;depth<=(d==3?0u:4u);depth++)for(unsigned a=0;a<=(d==3||depth==4?0u:1u);a++){
        HfxVlanAux aux={a!=0,true,0x88a8,73};
        for(unsigned k=0;k<8;k++){
            uint8_t b[128]={0};unsigned off=d==0?14:d==1?16:d==2?20:0;
            unsigned tp=d==0?12:d==1?14:0;unsigned v=k<3?4:6;
            unsigned type=v==4?0x0800:0x86dd;
            if(d!=3){be16(b+tp,depth?0x8100:type);for(unsigned j=0;j<depth;j++){be16(b+off,1+j);be16(b+off+2,j+1<depth?0x8100:type);off+=4;}}
            uint8_t *ip=b+off;size_t len,l4;NxStatus st,ext=NX_OK;NxRoute route;
            if(v==4){
                len=k==2?44:36;ip[0]=0x45;be16(ip+2,(unsigned)len);be16(ip+6,k==1?0:0x2000);ip[9]=51;
                ip[20]=17;ip[21]=1;/* AH fixed size: 12 bytes */
                l4=32;be16(ip+l4,123);be16(ip+l4+2,456);if(k==2)be16(ip+l4+4,20);
                st=k==1?NX_MALFORMED:NX_FRAGMENT;route=k==1?NX_NONE:NX_REASSEMBLY;
            }else{
                ip[0]=0x60;ip[6]=44;ip[40]=k==4?58:60;ip[43]=k==4?0:1;
                if(k==4){len=48;l4=48;}else{ip[48]=58;ip[49]=0;l4=56;len=k==3?56:64;}
                be16(ip+4,(unsigned)(len-40));
                st=k<=4?NX_MALFORMED:NX_FRAGMENT;route=k<=4?NX_NONE:NX_REASSEMBLY;
            }
            size_t wire=off+len,n=wire,cap=wire;
            if(k==6){n=off+l4+2;st=NX_PREFIX;route=NX_NONE;}
            if(k==7){n=cap=off+l4+2;st=NX_SNAPLEN;route=NX_NONE;}
            verify(b,n,cap,wire,dlts[d],&aux,st,route,ext);
            if(k==5){verify(b,off+l4+4,wire,wire,dlts[d],&aux,NX_FRAGMENT,NX_REASSEMBLY,NX_PREFIX);verify(b,off+l4+4,off+l4+4,wire,dlts[d],&aux,NX_FRAGMENT,NX_REASSEMBLY,NX_SNAPLEN);}
        }
    }
    printf("checks=%u classification_mismatches=%u endpoint_quarantine=PASS immutability=PASS\n",checks,failures);
    return failures?1:0;
}
