#define _POSIX_C_SOURCE 200809L
#include "ioc_root.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
static const uint8_t digest[32]={9};
static void key(uint8_t k[17],unsigned i){memset(k,0,17);k[0]=6;k[1]=0x20;k[2]=1;k[3]=0x0d;k[4]=0xb8;k[5]=(uint8_t)i;k[14]=1;k[15]=2;k[16]=3;}
static void check(hr_store *s,unsigned i,int expected){uint8_t k[17];key(k,i);hr_hits h;assert(hr_lookup(s,1,k,17,15,&h)==expected);assert(h.n==(unsigned)expected);}
static void add(hr_store *s,unsigned i){uint8_t k[17];key(k,i);assert(hr_add(s,1,k,17,1,1,10,20,1,digest));}
static void classes(hr_store *s,unsigned want){uint32_t high[4],unused[4];uint64_t reserved;hr_reclaim_quiescent(s);assert(hr_page_classes(s,high,unused,&reserved));assert(high[want]>unused[want]);printf("class=%u active=%u,%u,%u,%u reserved_page_bytes=%llu\n",want,high[0]-unused[0],high[1]-unused[1],high[2]-unused[2],high[3]-unused[3],(unsigned long long)reserved);}
int main(void){const uint32_t caps[7]={512,512,512,512,512,512,512};const char *p="adaptive.journal";unlink(p);hr_store *s=hr_open(p,1,1<<20,caps);assert(s);unsigned bounds[]={4,16,64,256},start=0;for(unsigned c=0;c<4;c++){assert(hr_begin(s));for(unsigned i=start;i<bounds[c];i++)add(s,i);for(unsigned i=0;i<256;i++)check(s,i,i<start);assert(hr_end(s,0));for(unsigned i=0;i<256;i++)check(s,i,i<start);assert(hr_begin(s));for(unsigned i=start;i<bounds[c];i++)add(s,i);assert(hr_end(s,1));for(unsigned i=0;i<256;i++)check(s,i,i<bounds[c]);classes(s,c);start=bounds[c];}assert(hr_begin(s));for(unsigned n=1;n<=63;n++){char name[64];memset(name,'a',n);assert(hr_add(s,3,name,n,1,1,10,20,1,digest));}assert(hr_end(s,1));for(unsigned n=1;n<=63;n++){char name[64];memset(name,'a',n);hr_hits h;assert(hr_lookup(s,3,name,n,15,&h)==1);name[n-1]='b';assert(hr_lookup(s,3,name,n,15,&h)==0);}hr_close(s);s=hr_open(p,0,1<<20,caps);assert(s&&!hr_readonly(s));for(unsigned i=0;i<256;i++)check(s,i,1);classes(s,3);hr_close(s);unlink(p);puts("PASS all promotion boundaries, abort isolation, dense full occupancy, variable-length keys and replay");}
