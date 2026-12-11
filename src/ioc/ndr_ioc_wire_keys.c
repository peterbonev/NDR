#include "ndr_ioc_wire_keys.h"
#include "ndr_ioc_l7.h"
#include <string.h>
static unsigned be16(const uint8_t*p){return ((unsigned)p[0]<<8)|p[1];}
int nl_dns_key(const uint8_t*b,size_t n,uint8_t out[HR_MAX_KEY],unsigned*len){
 if(!len||!out)return 0;
 *len=0;if(!b||n<17||n>271||((be16(b+2)&~0x0100u)!=0)||be16(b+4)!=1||be16(b+6)||be16(b+8)||be16(b+10))return 0;
 size_t pos=12;while(pos<n){unsigned z=b[pos++];if(!z)break;if(z>63||z>n-pos)return 0;pos+=z;}
 if(pos<=13||pos>n||b[pos-1]||n-pos!=4||!be16(b+pos)||be16(b+pos+2)!=1)return 0;
 return ni_dns_key(b+12,pos-12,out,len);
}
int nl_tls_key(const uint8_t*b,size_t n,uint8_t out[HR_MAX_KEY],unsigned*len){
 if(!len||!out)return 0;
 *len=0;if(!b||n<9||n>8192)return 0;
 uint8_t hello[4100];size_t pos=0,used=0;
 while(pos<n){if(n-pos<5||b[pos]!=22||b[pos+1]!=3||b[pos+2]>3)return 0;unsigned z=be16(b+pos+3);pos+=5;if(!z||z>n-pos||z>sizeof hello-used)return 0;memcpy(hello+used,b+pos,z);used+=z;pos+=z;}
 if(used<39||hello[0]!=1||(((size_t)hello[1]<<16)|((size_t)hello[2]<<8)|hello[3])!=used-4||hello[4]!=3||hello[5]>3)return 0;
 pos=38;unsigned sid=hello[pos++];if(sid>32||sid>used-pos)return 0;pos+=sid;
 if(used-pos<2)return 0;
 unsigned cs=be16(hello+pos);pos+=2;if(cs<2||(cs&1)||cs>used-pos)return 0;pos+=cs;
 if(pos==used)return 0;
 unsigned cm=hello[pos++];if(!cm||cm>used-pos||!memchr(hello+pos,0,cm))return 0;pos+=cm;
 if(used-pos<2||be16(hello+pos)!=used-pos-2)return 0;
 pos+=2;uint8_t seen[8192]={0};const uint8_t*name=NULL;unsigned nn=0;
 while(pos<used){if(used-pos<4)return 0;unsigned type=be16(hello+pos),z=be16(hello+pos+2);pos+=4;if(z>used-pos||(seen[type/8]&(1u<<(type%8))))return 0;seen[type/8]|=(uint8_t)(1u<<(type%8));if(type==0xfe0d)return 0;
 if(type==0){if(z<5||be16(hello+pos)!=z-2||hello[pos+2]!=0)return 0;nn=be16(hello+pos+3);if(!nn||nn!=z-5)return 0;name=hello+pos+5;}
 pos+=z;}
 return name&&nj_tls_sni(name,nn,1,0,out,len);
}
