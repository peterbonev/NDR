#include "ndr_ioc.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint32_t rng=0x789123ab;static uint32_t rnd(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
int main(void){uint8_t b[256],copy[256];ni_packet p={.ref={1,2,3,4,5},.utc_sec=15};unsigned count=0;
 for(unsigned k=0;k<50000;k++){size_t n=rnd()%sizeof b;for(size_t i=0;i<n;i++)b[i]=(uint8_t)rnd();if(n>=14){unsigned t=k%4;b[12]=t==0?0x08:t==1?0x86:t==2?0x81:0x91;b[13]=t==1?0xdd:0;}memcpy(copy,b,n);p.ip_version=4;p.have_ports=1;int r=ni_ethernet(b,n,&p);assert(r>=-1&&r<=1&&!memcmp(b,copy,n));assert(p.ref.sequence==2&&p.utc_sec==15);if(r!=1)assert(!p.ip_version&&!p.have_ports);else assert(p.ip_version==4||p.ip_version==6);count++;}
 puts("PASS 50,000 deterministic mutated/truncated Ethernet frames; no input mutation or stale metadata on rejection");assert(count==50000);}
