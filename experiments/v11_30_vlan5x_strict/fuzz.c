#include "ndr_strict.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static uint32_t rng=0x5391a4u;
static uint32_t next(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
int main(void){
    static const unsigned dlts[]={1,113,276,101,999};
    static const unsigned protos[]={6,17,0,44,51,60,58,59};
    for(unsigned i=0;i<200000;i++){
        uint8_t bytes[256],zero[16]={0};for(unsigned j=0;j<sizeof bytes;j++)bytes[j]=(uint8_t)next();
        unsigned d=dlts[next()%5];size_t off=d==1?14:d==113?16:d==276?20:0;
        unsigned v=next()&1?4:6;
        if(off){size_t t=d==1?12:d==113?14:0;bytes[t]=v==4?8:0x86;bytes[t+1]=v==4?0:0xdd;}
        bytes[off]=v==4?0x45:0x60;bytes[off+(v==4?9:6)]=(uint8_t)protos[next()%8];
        size_t wire=1+next()%256,cap=next()%(wire+1),n=next()%(cap+1);
        if(i%2==0){size_t logical=wire>off?wire-off:0;if(v==4){bytes[off+2]=(uint8_t)(logical>>8);bytes[off+3]=(uint8_t)logical;}else{size_t pl=logical>=40?logical-40:0;bytes[off+4]=(uint8_t)(pl>>8);bytes[off+5]=(uint8_t)pl;}}
        uint8_t *f=malloc(n+1);assert(f);memcpy(f+1,bytes,n);
        PacketRecord p;memset(&p,0xa5,sizeof p);p.sequence=91;
        NxResult r=nx_decode(f+1,n,cap,wire,d,n<cap,NULL,true,&p);
        assert(!memcmp(f+1,bytes,n)&&p.sequence==91);
        if(r.route==NX_SESSION||r.route==NX_HEADERS){assert(r.status==NX_OK&&p.have_ports&&(p.protocol==6||p.protocol==17));assert(r.l3<=r.l4&&r.l4<=r.end&&r.end<=wire);assert(r.route!=NX_SESSION||r.end<=n);}
        else{assert(!p.have_ports&&!p.ip_version&&!p.protocol&&!p.sport&&!p.dport&&!p.fragment&&!p.tcp_flags);assert(!memcmp(p.src,zero,16)&&!memcmp(p.dst,zero,16));}
        free(f);
    }
    printf("PASS deterministic mutation safety: 200000 cases; no published partial identities\n");return 0;
}
